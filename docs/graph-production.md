# 图谱生产驱动与快照

对应设计 §5.2.3（T2 知识图谱与 CDC）及附录 A。本批把图存储从内存／SQLite 占位扩展到 **NebulaGraph 主存储**与 **Neo4j 可选后端**，并补齐时序边、批量写入、只读查询防护、流式快照导出／恢复／校验、CDC 后端无关接线与生产档护栏。修复后的关键语义包括：查询仅允许单语句、起始动词／子句白名单、写关键字黑名单、禁止调用方自带 `LIMIT/SKIP`（清洗器正确处理单双引号 `''`/`""` 转义、反引号标识符与块/行注释，未闭合引号/注释直接拒绝）；Nebula 边 rank 采用 **edge_id 先查复用原 rank、新边按 valid_from 微秒（时序）或最大 rank+1（非时序）递增分配**；三后端统一**规范合并语义**（props 逐键覆盖、valid_from 取最早、evidence 去重并集、其余覆盖），Neo4j 用单条 Cypher 原子完成合并；Nebula 查询使用客户端有界超时（超时只关闭发起查询时捕获的池）；快照使用流式导出、时间规范化的 `content_hash`、append-only `SHA256SUMS` 与清单文件锁；`iter_nodes/iter_edges` 统一按批 keyset 分页。

真实 NebulaGraph／Neo4j 集群验收、5000 TPS 边更新、3 跳 P95 ≤300ms、快照上传 MinIO(WORM) 与故障演练仍**未完成**。本文件不把注入替身或本地快照测试当作外部系统验收。

## 设计依据与边界

- §5.2.3 要求以 NebulaGraph 为主图存储、Neo4j 作为 D1 小规模可选后端，承载亿边级时序知识图谱、CDC 秒级更新与每日快照。
- 附录 A 要求实体／关系带 `valid_from / valid_to / confidence / evidence_ids`，时序边通过关闭旧边保留历史，而不是覆盖删除。
- §7.4 的 5000 TPS 边更新与 3 跳子图 P95 ≤300ms 是**生产验收目标**。本批只提供批量／逐条写入与耗时记录能力，不做性能声明。
- 本批范围：两后端驱动、Schema 幂等初始化、时序边历史、写入合并语义、只读查询防护、本地快照链、`iter_*` keyset 分页、CDC 接线、配置与生产护栏。
- 不在本批范围：真实集群联调、跨机故障切换、容量压测、快照外部锚定（MinIO WORM／immudb）、定时快照调度、独立只读数据库账号。

Schema 数量以代码枚举为准：`NodeLabel` 为 **19** 类、`RelationType` 为 **26** 类。附录 A 标题写 18 实体但正文表格实际枚举 19 类（含 `AgentTask`），仓库按枚举值实现并在测试中固定该事实。

## 实现与语义

### NebulaGraph 主存储

- **惰性连接**：模块顶层不导入 `nebula3`；首次建连才导入。未安装 `graph` extra 时抛 `ConfigurationError("Nebula backend requires the graph extra")`。连接池最大 10 条连接；会话获取使用有界等待（默认 5000ms），每次读写获取会话、执行 `USE <space>`，退出时 `release()`。超时后的会话标记为 dirty，不再归还连接池。
- **Schema 初始化**：`ensure_schema()` 执行 `CREATE SPACE IF NOT EXISTS ... (vid_type=FIXED_STRING(256))`、19 个 `CREATE TAG IF NOT EXISTS` 与 26 个 `CREATE EDGE IF NOT EXISTS`。`CREATE SPACE` 异步生效，`ensure_schema()` 通过 `DESC SPACE` 轮询等待（默认预算 30s）后再 `USE`（最多重试 3 次、间隔 0.2s）；失败向上抛 `GraphStoreError`。首次读写前自动惰性调用（`_lazy_ensure`），模块级锁 + 实例锁双检，进程内用 `_schema_ready` 去重；DDL 均带 `IF NOT EXISTS`，重复执行由服务端保持幂等。
- **属性 JSON 序列化**：所有 Tag／Edge Type 共用同一属性集 `id, props, valid_from, valid_to, confidence, evidence_ids, source`，边额外带 `edge_id`。NebulaGraph 不支持任意嵌套 JSON 属性，因此 `GraphNode.props`／`GraphEdge.props` 统一以**紧凑 JSON 字符串**写入 `props` 列（键排序、保留中文），`evidence_ids` 以 JSON 字符串数组写入；读取端逆序列化还原为 dict/list。用户属性无法直接下推为 `v.<prop>` 过滤，`find_nodes(**props)` 先按标签取候选，再在 Python 侧精确匹配。
- **时间戳**：`datetime` 写为 **UTC epoch 微秒的整数字面量**（精确整数运算，无浮点误差），`valid_to=None` 写 `NULL`；读取时 `int` → 带 UTC 时区的 `datetime`。读取侧兼容升级前的秒级整数（绝对值小于 `10**11` 视为秒）。这是与 Neo4j 原生微秒 `datetime` 对齐的修复；旧文档中的“秒级 timestamp、亚秒截断”已不再成立。
- **rank 分配（edge_id 先查 + 递增）**：边的存储主键为 `src + dst + rank`，**rank 不再使用 `edge_id` 的 crc32 映射**。写入前先用 `MATCH ... WHERE e.edge_id == $eid` 查现有边：
  - 命中同端点同类型 → 复用原 rank 合并写回（稳定 `edge_id` 的重放不会产生新物理边）；
  - 命中但端点或类型不符 → `GraphStoreError`（`edge_id` 冲突）；
  - 未命中 → 分配新 rank：时序边（`EDGE_SCHEMA[rel].temporal`）用 `valid_from` 的 UTC epoch 微秒；非时序边用该 `(src, type, dst)` 上最大 `rank+1`。分配结果与既有边同 rank 时递增重试（上限 16 次，仍冲突抛 `GraphStoreError`）。
  写入／读取／关闭边的 `FETCH`、`UPDATE EDGE` 路径使用同一 rank 计算，避免读到或改到同端点其它历史的边。
- **同微秒/跨进程碰撞边界**：时序边新 rank 由 `valid_from` 微秒决定，两个不同进程在同一微秒对同一对端点新建不同 `edge_id` 的时序边时仍可能同 rank 覆盖；本机（Windows 时钟精度约 1ms）单进程内连续写入会被递增重试化解。跨进程窗口属残余风险，依赖写入幂等键重放与「冲突时报错」的上界重试，不静默丢历史。该方案不用于完整性或身份校验。
- **标签还原**：`GO` 只返回 `src(edge)`／`dst(edge)` 的 vid，不返回节点标签。`neighbors`／`close_active_edge` 优先从边 Schema 推断端点标签；当关系端点标签不唯一时再发 `MATCH ... RETURN labels(v)` 精确还原。**关闭边时标签无法核实一律跳过，不回退放行**；rank 解析失败同样跳过，并分别计入 `stats()["close_label_skipped"]`／`stats()["close_rank_skipped"]`。返回的关闭计数只包含已核实标签且 rank 合法的边。
- **读写合并语义**：单条 `upsert_node`／`upsert_edge` 先按主键 `FETCH` 现有值，命中后按 memory 后端语义在 Python 侧合并：节点与边均**覆盖合并 `props`**、`valid_from` 取最早值、`valid_to`／`confidence`／`source` 采用本次输入、`evidence_ids` 去重并集（已有在前）。未命中则直接写入输入值。边按 `edge_id` 先查现有 rank：同一 `edge_id` 复用原 rank 合并；不同 `edge_id`（时序历史）分配新 rank 共存。关闭时序边仍通过 `close_active_edge` 显式完成。该读-改-写**不是事务**：合并的幂等/单调性质（evidence 并集单调、valid_from 单调最小）保证重放与重试安全，但并发写入可能丢失其中一方的增量，跨进程强一致需业务侧幂等键与重放。
- **批量写入**：nGQL 的 graphd 单条请求只接受一条语句，`upsert_many` 因此**逐条**执行一条 `UPSERT VERTEX`／`UPSERT EDGE`（不拼接分号），每条写前先 FETCH 现有值做上述合并。**不提供跨条目原子性**：第 N 条失败时前 N-1 条已生效，异常 `detail` 带出 `written`。`batch_size` 属性仅为旧配置兼容保留，不再触发多语句拼接。
- **子图与快照**：`subgraph` 使用 `MATCH p=(root)-[e*1..hops]-() WHERE id(root) == "..."`，只把实测耗时写入 `SubGraph.query_ms`；`snapshot()` 是**统计式**快照，按 19 个标签／26 个关系类型分别 `count()`，返回 `backend/node_count/edge_count/by_label/edge_by_type/full=False`，**不返回节点／边明细列表**。需要明细时使用 `iter_nodes`／`iter_edges`。
- **keyset 分页**：`iter_nodes` 使用 `MATCH (v) WHERE id(v) > $last ... ORDER BY id(v) LIMIT $batch`，`iter_edges` 使用 `MATCH ()-[e]->() WHERE e.edge_id > $last ... ORDER BY e.edge_id LIMIT $batch`；不使用 `SKIP`。读取侧丢弃 `node_id/edge_id <= last` 的非单调重复；整页无进展时抛 `GraphStoreError`，绝不静默死循环。`label=None` 时 Nebula 的 `iter_nodes` 枚举所有顶点（不额外限定平台标签）；快照工具始终逐平台标签调用，不依赖该全局形态。
- **接口形态**：`iter_nodes`／`iter_edges` 统一按批返回 `list[GraphNode]`／`list[GraphEdge]`（每批 ≤ batch_size，空批不 yield），四个后端形态一致；`label=None` 时 Nebula 枚举全部顶点但跳过非平台标签（计数 `foreign_skipped`），快照工具始终逐平台标签调用。

### Neo4j 可选后端

- **原生图存储**：节点以 Neo4j Label 存储，关系以原生 RelationshipType 存储；不引入中间表或外部 JSON 图。驱动惰性导入，首次使用才 `GraphDatabase.driver(uri, auth=(user, password))`；未安装驱动时抛 `ConfigurationError("Neo4j backend requires the graph extra")`。
- **属性编码**：Neo4j 服务端不允许把 map 作为属性值持久化，因此 `props` 仍以**紧凑 JSON 字符串**存放在节点／关系属性 `props` 中，读取端逆序列化。`NodeSchema.key_props` 中合法且可持久化的标量属性（排除 `node_id/props/valid_from/valid_to/confidence/evidence_ids/source`）会同时**镜像**为顶层原生属性（如 `device_uuid`、`ip`），供 `CREATE INDEX` 使用；用户属性的 `find_nodes` 过滤仍在 Python 侧完成。
- **Schema 初始化**：`ensure_schema()` 为 19 个节点标签创建 `node_id` 唯一约束、为 26 个关系类型创建 `edge_id` 唯一约束，并为可镜像的 `key_props` 创建索引，全部使用 `IF NOT EXISTS`。关系唯一约束语法要求 **Neo4j 服务器 ≥ 5.7**。所有读写入口通过 `_lazy_ensure` 在首次执行前自动初始化；进程内用 `_schema_ready` 去重，集成测试验证显式重复调用仍幂等。旧文档“平台不会自动调用 Neo4j `ensure_schema()`”已不再成立。
- **节点 upsert（原子合并）**：以 `MERGE (n:<Label> {node_id: ...})` 定位，合并语义在**单条 Cypher 内原子完成**（无读改写往返）：`ON CREATE` 写入全部属性；`ON MATCH SET n.props = coalesce(n.props, {}) + $props`（逐键覆盖合并）、`n.evidence_ids = n.evidence_ids + [x IN $evidence_ids WHERE NOT x IN n.evidence_ids]`（服务端去重并集，已有在前）、`confidence/source/valid_to` 覆盖、**不写 `valid_from`**（保留最早）。纯 Cypher，无 APOC。
- **edge_id 关系语义（原子合并）**：一条关系由「关系类型 + `edge_id`」共同标识。写入时先 `MATCH` 两端节点，再 `MERGE (a)-[r:<TYPE> {edge_id: row.edge_id}]->(b)`；并发去重由 `FOR ()-[r:TYPE]-() REQUIRE r.edge_id IS UNIQUE` 约束保证。`ON CREATE` 写入全部属性；`ON MATCH` 与节点同规范合并（`r.props = coalesce(r.props,{}) + $props`、evidence 服务端过滤并集、`confidence/source/valid_to` 覆盖、`valid_from` 不写）。不同 `edge_id` 的同类型关系天然并存，即历史边保留；**不按 `edge_id` 直接 `MERGE` 关系而不匹配端点**，避免同一 `edge_id` 出现在不同端点时被错误合并。
- **端点约束**：Neo4j 关系必须依附已存在的端点节点。`upsert_edge`／`upsert_many` 在端点缺失时抛 `GraphStoreError`（内存后端允许悬空边）。批量边写入会核对返回计数与本批行数，缺端点即失败。
- **关闭时序边**：`close_active_edge` 的签名不含源标签；当关系 Schema 只有一个源标签时按该标签收紧匹配，多源标签关系（如 `TRIGGERS`）只按 `node_id` 匹配，目标标签由参数过滤，命中所有 `valid_to IS NULL` 的关系并统一设置关闭时间。
- **批量写入**：`upsert_many` 先按 Label 分组节点、按 `(关系类型, 源标签, 目标标签)` 分组边，再用 `UNWIND $rows` 参数化批量执行，`BATCH_SIZE=500`。单批原子、跨批不保证原子；任一批失败抛 `GraphStoreError`，异常 `detail` 带已提交条数 `written`，此前批次可能已提交。节点批次的证据并集采用“先读后写”两次往返。
- **快照与分页**：`snapshot()` 按平台 Schema 逐标签／逐关系类型 `count()`，返回 `backend/node_count/edge_count/by_label/edge_by_type/full=False`，不分页且不返回明细。明细通过 `iter_nodes`／`iter_edges` 的 keyset 分页读取：`node_id/edge_id > $last ORDER BY ... LIMIT $batch`，`label=None` 时显式限定为平台 19 个标签，避免混入共享库中的外来标签。

### 两后端语义差异

| 维度 | NebulaGraph | Neo4j |
|---|---|---|
| 图模型 | Tag / Edge Type，边主键 `src+dst+rank` | Label / RelationshipType，关系由 `edge_id` 唯一约束标识 |
| `props` 存储 | JSON 字符串 | JSON 字符串；`key_props` 额外镜像为原生标量属性 |
| 时间精度 | 微秒整数 `timestamp`（兼容旧秒级读取） | 原生 `datetime`（微秒级，UTC） |
| 同一对端点多条边 | 时序边按不同 `valid_from` 微秒得到不同 rank；同微秒会覆盖 | 不同 `edge_id` 关系可并存 |
| 节点重复写入 | FETCH 后合并：`props` 覆盖合并、`valid_from` 取最早、证据并集 | `ON MATCH` 原子合并：`props` 逐键覆盖、`valid_from` 保留既有值、证据服务端过滤并集 |
| 边重复写入 | 按 `edge_id` 复用原 rank 后合并：`props` 覆盖合并、`valid_from` 取最早、证据并集 | `ON MATCH` 原子合并：同节点规范（`valid_from` 不写） |
| 悬空边 | 客户端不预检端点，真实服务端行为未验证 | 拒绝，端点必须存在 |
| 批量大小 | 逐条单语句执行，无批量拼接 | 500 行 UNWIND／批 |
| `find_nodes` 属性过滤 | Python 侧精确匹配 | Python 侧精确匹配 |
| 返回顺序 | 未声明，由存储决定 | 未声明 `ORDER BY` 的读取由 Neo4j 决定 |
| 快照明细 | 统计式，`iter_*` keyset 分页 | 统计式，`iter_*` keyset 分页 |
| `iter_*` 返回形态 | 每批 `list[GraphNode]`／`list[GraphEdge]`（≤ batch_size） | 每批 `list[GraphNode]`／`list[GraphEdge]` |

另有与内存后端的差异：内存后端节点与边均为规范合并语义（props 逐键覆盖、valid_from 最早、evidence 并集）、允许悬空边、按插入序返回；两生产后端不保证读取顺序。

### 时序边历史

- 所有边带 `valid_from`／`valid_to`；`valid_to=None` 表示当前有效。关闭旧边使用 `close_active_edge(rel_type, src_id, dst_label, at)`，只处理 `valid_to` 为空的边，返回关闭条数；重复调用返回 0。
- `EntityAnchor.assign_ip` 在新 IP 分配时先查当前有效 `ASSIGNED_IP` 边：同一 IP 直接返回既有边（幂等）；旧边先关闭再建新边；若活动边的 `valid_from` 晚于本次事件时间（延迟／重放旧租约），拒绝回退当前绑定。
- 历史轨迹可通过 `EntityAnchor.ip_history(device_uuid)` 读取，按 `valid_from` 倒序返回 IP、起止时间、置信度与证据。节点／边均不因时序更替而删除。
- Nebula 用 `valid_from` 微秒 rank 让同一对端点的多条历史边共存；Neo4j 用不同 `edge_id` 让同类型关系共存。两生产后端的 `snapshot()` 都是统计式，只返回总数与标签／关系分布，不返回明细或 active／closed 拆分；`active_edges/closed_edges` 只在内存／SQLite 后端的快照中提供。

### 批量写入与 5000 TPS 的关系

- `GraphStore.upsert_many(nodes, edges)` 的默认实现逐条调用 `upsert_node`／`upsert_edge`，先写全部节点再写边；Nebula 与 Neo4j 各自覆盖本方法。
- Nebula 受 graphd 单语句限制，`upsert_many` 逐条执行并逐条 FETCH 合并，吞吐受网络往返限制；Neo4j 使用 `UNWIND` 每批 500 行。两者都**不提供跨批原子性**，调用方需以幂等键（`edge_id`／`(label, node_id)`）重放。
- 两后端都会在写入前完成全部入参与 Schema 校验；失败立即抛出，不吞异常、不做部分回滚。Neo4j 额外要求边端点已存在，批量边计数不符即失败。
- 批量写是达到 5000 TPS 边更新的**基础能力**，不是吞吐证明：批大小、网络往返、服务端分区／副本、索引与并发都会影响实际吞吐。本批没有真实集群压测，也不在任何接口中宣称 5000 TPS 已达成。
- CDC 当前按事件逐条写入图谱，**未调用 `upsert_many`**；即使后端批量能力可用，CDC 端到端吞吐与 1 秒预算仍未经真实负载验证。

## 只读查询防护

`GraphQuery` 固定 `read_only=True`、默认 `timeout_ms=3000`、`max_rows=1000`。两后端共同规则：

- `read_only is not True`、空查询、非正整数 `timeout_ms`／`max_rows` 一律拒绝。
- 先用词法清洗剥离块注释 `/*...*/`、行注释 `//...`、单引号字符串（处理 `''` 转义）、双引号字符串（处理 `""` 转义）、反引号标识符（处理 ` `` ` 转义），未闭合引号／注释直接 `ValidationError`；再在清洗后的文本上检查：**只允许单条语句**（去掉尾部一个或多个分号后不得再出现分号）。
- **起始动词／子句白名单**：不匹配即拒绝。
- **写操作关键字整词黑名单**：命中即抛 `ValidationError`。
- **禁止调用方自带 `LIMIT/SKIP`**：查询文本中出现任一关键字即拒绝；行数硬上限由后端统一追加 `LIMIT max_rows`（换行追加，避免落入行尾注释）。
- 查询只路由到读路径（Neo4j `RoutingControl.READ`；Nebula 通过允许的只读起始动词与读路径执行）。

| 后端 | 起始白名单 | 写关键字／子句黑名单 | 额外限制 | 超时实现 |
|---|---|---|---|---|
| NebulaGraph | `MATCH`, `GO`, `FETCH`, `SHOW`, `YIELD`, `LOOKUP`, `FIND`, `EXPLAIN`, `PROFILE` | `MERGE/CREATE/DELETE/DROP/SET/REMOVE/UPDATE/INSERT/CLEAR/ALTER/GRANT/REVOKE/UPSERT/SUBMIT/REBUILD/CHANGE/BALANCE/KILL/SIGN/FLUSH/RESET` | 禁止自带 `LIMIT/SKIP`；可使用 `execute_parameter` 参数化 | 客户端 `ThreadPoolExecutor` + `timeout_ms` 有界 future；超时标记会话 dirty、丢弃连接池并抛 `GraphStoreError("图查询超时")` |
| Neo4j | `MATCH` / `OPTIONAL MATCH` | `MERGE/CREATE/DELETE/SET/REMOVE/DROP/DETACH/FOREACH/LOAD/UNWIND/CALL` | 禁止自带 `LIMIT/SKIP`；`CALL {` 子查询与过程调用一并拒绝 | `neo4j.Query(text, timeout=seconds)`，等价事务超时 |

边界必须明确：

- 写关键字与起始白名单检查是**文本层防护**，不是完整 Cypher／nGQL 解析器，也不是数据库权限边界；它显著收窄了写操作与多语句注入面，但不宣称覆盖所有语法／存储过程绕过路径。生产部署仍应为图查询配置独立只读账号或只读端点，该接入尚未实现。
- `max_rows` 在“调用方不能自带 `LIMIT/SKIP`、后端统一追加”的语义下是**硬上限**；但 HTTP 层未另设结果集裁剪，且它不是数据库资源配额。文本层防护不能替代服务端权限与配额。
- Neo4j 的 `timeout` 是驱动／事务层超时；Nebula 的客户端超时只能停止等待，**不能中断已在服务端执行的 nGQL**，后台线程可能继续跑完，随后连接池被丢弃。不能据此声称查询在 3 秒内一定中止。
- `read_only=True` 是应用层标志，不会修改数据库会话权限；生产只读账号、TLS 与认证集群仍未接入验收。

## 快照导出、恢复与完整性基线

工具入口：`python -m campus_aegis.graph.snapshot_tool export|restore|verify`，实现位于 `src/campus_aegis/graph/snapshot_tool.py`。

### 流式导出与 `iter_*` keyset 分页

- **export**：通过 `store.iter_nodes(label)` 逐平台标签枚举节点、通过 `store.iter_edges()` 枚举边，逐标签／逐关系类型与 `node_count(label)`／`edge_count(rel_type)` 核对；**不调用 `snapshot()`，也不回退到 `find_nodes`**。枚举数量不符立即抛 `GraphStoreError`，绝不写残缺快照，也不登记哈希基线。
- **流式落盘**：JSON 数组按批写入，文件和 `SHA-256` 边写边算（`_HashingWriter`）；文件名 `graph-snapshot-<UTC 微秒时间戳>-<uuid4 前 8 位>.json`（随机后缀防 Windows 同微秒覆盖）；先写同目录随机 `.tmp`、`flush` + `fsync` 后 `os.replace` 原子落盘。整个导出在清单文件锁内执行（同进程线程锁 + 跨进程独占锁文件 `.manifest.lock`，获取失败重试 3 次后报错，finally 清理）。
- **格式**：`schema_version` 固定为 `graph.snapshot.v1`，包含 `exported_at`、`backend`、`node_count`、`edge_count`、`nodes`、`edges`、`content_hash`。
- **keyset 分页**：基类默认实现按 `(node_id, label)` 排序后切片，属于未覆盖后端的兜底（会物化全部数据）；内存／SQLite 使用内部排序切片；Neo4j 使用 `node_id/edge_id > $last ORDER BY ... LIMIT $batch`；Nebula 使用 `id(v)/edge_id > $last ORDER BY ... LIMIT $batch`。均不使用 `SKIP`，`batch_size` 必须为正整数。Neo4j 在无法推进时停止；Nebula 在整页无进展时抛 `GraphStoreError`。
- **返回形态**：四个后端的 `iter_nodes`／`iter_edges` 统一按批返回 `list[GraphNode]`／`list[GraphEdge]`（每批 ≤ batch_size，空批不 yield），`snapshot_tool` 按批消费；Nebula 与 Neo4j 的 keyset 分页均有乱序丢弃计数与无进展检测，整页解码失败抛 `GraphStoreError` 而非静默截断。

### `content_hash`

- `content_hash` 是规范内容的 SHA-256：节点按 `(label, node_id)` 排序、边按 `edge_id` 排序后，以稳定字段序列化（`sort_keys`、紧凑分隔符、UTF-8），每条记录带 `N`／`E` 前缀逐条喂入同一个哈希；所有 `datetime` 字段统一折算为 UTC epoch 微秒整数（naive 视为 UTC），与落盘 JSON 表示一致，跨后端、跨时区、与迭代顺序均无关。
- 导出端写入 `content_hash`；恢复端先重算并与声明值做 `hmac.compare_digest`，写后再全量枚举重算，不一致即失败。`verify` 同样校验该值。
- 流式边界：JSON 数组本身是流式写入，但 `content_hash` 需要全局排序，当前实现会持有 O(节点数 + 边数) 条紧凑记录后再哈希；没有外部排序。亿边级内存占用未验证。

### `SHA256SUMS` append-only 基线

- 每次 export 只向同目录 `SHA256SUMS` **追加**新文件条目（`<64位小写哈希>  <文件名>`），旧条目逐行原样保留，**绝不重算旧文件哈希**，避免把被篡改的旧快照重新“洗白”。追加是整文件读-改-写 + 原子替换（`os.replace`），并在清单文件锁内完成；同名文件已登记时拒绝追加。
- 同名文件已登记时拒绝追加；读取时同名条目以**首个**为准，后追加的同名条目不能覆盖旧基线。文件名必须是纯文件名，不允许路径分隔符。
- `restore`／`verify` 先算文件 SHA256，与清单做 `hmac.compare_digest`；哈希不符、清单缺失或该文件无记录都失败。`verify` 还会校验清单中的**全部**登记文件，任一缺失或篡改都失败；目录内未登记的快照文件作为 warning 报告，不静默忽略。

### restore 与 verify

- **restore**：校验文件 SHA256、`schema_version`、`content_hash`、声明计数、节点／边重复、边端点 Schema 后，先节点后边逐条 `upsert_node`／`upsert_edge`。目标平台库非空时默认拒绝；`--force` 允许 upsert 回放，但**不删除快照外条目**，写后仍以 `content_hash` 全量核对，快照外多余条目会导致失败。
- 重复恢复采用内容哈希幂等：目标库内容哈希与快照一致时返回 `already_restored=True`、`written=0`，不重写。写入期间维护同目录 `.restore-in-progress` 标记（含快照名、PID、开始时间、`force`），正常结束或异常退出均删除；残留标记会被检测并告警。
- **verify**：只读校验清单全部条目、文件哈希、格式版本、`content_hash`；`--with-store` 额外逐标签／逐类型读取当前库计数并返回 `store.match`。哈希不符或当前库计数不匹配时退出码为 1。
- **完整性边界**：`SHA256SUMS` 只是**同目录本地基线**，不是不可篡改存储；能同时改写快照与清单即可绕过。MinIO(WORM) 上传、immudb 锚定、远端保留策略均属后续批次，本批不声称已实现。
- **一致性边界**：Nebula／Neo4j 的 `snapshot()` 只返回统计计数，工具通过多次公共接口调用枚举，**不是数据库级一致性快照**；导出期间的并发写入可能触发计数核对失败（失败优于静默残缺），但没有 MVCC 时间点隔离。`daily_snapshot` 目前只是配置项，仓库内没有定时调度器；快照导出需手动／外部调度触发。
- 亿边级导出耗时与内存占用未验证；Neo4j／Nebula 全量明细均通过 keyset 分页枚举。

## CDC 接线

`CdcGraphWriter(store, bus, latency_budget_ms=1000)` 只依赖 `GraphStore` 抽象接口，不感知后端类型，Nebula 与 Neo4j 通过同一接线工作。

- 订阅主题：`aegis.raw.ingest`、`aegis.asset.changed`、`aegis.asset.shadow_candidate`、`aegis.graph.cdc`。
- 处理事件：`TOPOLOGY_CHANGE`（交换机端口／DHCP 变化）、`IDENTITY_BINDING`（RADIUS 记账）、`ASSET_UPSERT`（NetBox／ITSM 台账）、`PASSIVE_FLOW`（镜像流量会话）。
- 拓扑变化调用 `EntityAnchor.assign_ip` 维护 `ASSIGNED_IP` 时序边，并写 `ASSET`／`SWITCH_PORT`／`CONNECTS_VIA`；身份绑定写 `ACCOUNT`／`ASSET` 与 `BOUND_TO`；资产台账写 `Asset`；被动流量写 `NetworkSession`。
- `PlatformApp.start()` 启动 CDC 写入器，`stop()` 停止；启动失败会回滚总线并关闭资源。
- `stats()` 暴露 `handled`、`written`、`slow`、`errors`。单事件耗时超过 `graph.cdc_latency_budget_ms` 只记录告警并累加 `slow`，不自动重试或限流；写入异常抛 `GraphStoreError`，在 Kafka 消费语义下事件不得确认，需由总线重放。
- 1 秒内完成更新是设计目标，不是已验收结果；CDC 逐条写入且无批量聚合，真实吞吐与端到端时延仍待验证。

## 生产护栏

- **强制位置**：`src/campus_aegis/graph/store.py` 的 `build_graph_store()` 是生产图后端的**唯一强制点**：`app.runtime_profile=production` 且 `graph.backend=memory` 时抛 `ConfigurationError`。`PlatformApp.bootstrap()` 与 `start()` 通过 `_enforce_production_graph_guardrail()` 提前重复检查，保证 bootstrap 在任何服务实例化之前失败；`start()` 还要求 Kafka 图消费使用持久化后端。测试同时覆盖工厂与生命周期两处。
- **NebulaGraph**：production 档在 `NebulaGraphStore.__init__` 的配置校验中要求按 `(host, port)` 去重后至少 **3 个 graphd 地址**，且 `nebula_user`／`nebula_password` 均非空；地址必须是 `host:port`，端口 1–65535；`nebula_space` 必须是合法标识符。校验发生在构造存储时，不代表真实认证／连通性已通过。
- **Neo4j**：production 档在 `Neo4jGraphStore.__init__` 的配置校验中要求 URI 为 `bolt+s://` 或 `neo4j+s://`（`bolt://`／`neo4j://` 被拒绝），且用户名／密码均非空。通用允许的 URI scheme 还包括 `bolt+ssc`／`neo4j+ssc`，但 production 只接受 `bolt+s`／`neo4j+s`。
- 两后端都惰性导入驱动，构造存储本身不联网；缺少 `graph` extra 在首次建连时报 `ConfigurationError`，不会静默回退到内存后端。
- 配置为 `production` 但使用 SQLite 不会被内存图护栏拦截；SQLite 是持久化后端，但是否满足亿边生产规模不在本批结论内。

## 配置与启动

安装图数据库客户端：

```text
pip install ".[graph]"
```

`pyproject.toml` 的 `graph` extra 声明 `nebula3-python>=3.6` 与 `neo4j>=5.20`；本机验证环境实际安装 `nebula3-python 3.8.3`、`neo4j 6.4.1`。客户端按需惰性导入，构造 `GraphStore` 不会联网。

| 配置 | 默认值 | 说明 |
|---|---|---|
| `graph.backend` | `memory` | `memory`／`sqlite`／`nebula`／`neo4j`；production 禁止 `memory` |
| `graph.sqlite_path` | `var/graph/graph.sqlite3` | SQLite 后端文件路径；相对路径按配置目录解析 |
| `graph.nebula_hosts` | `127.0.0.1:9669` | 逗号分隔的 `host:port`；production 至少 3 个去重后的 graphd |
| `graph.nebula_space` | `campus_aegis` | 目标 space，必须是合法标识符 |
| `graph.nebula_user` | `root` | NebulaGraph 用户名；production 必填 |
| `graph.nebula_password` | 空 | NebulaGraph 密码；由部署 Secret 注入；production 必填 |
| `graph.neo4j_uri` | `bolt://localhost:7687` | Neo4j URI；production 必须 `bolt+s://` 或 `neo4j+s://` |
| `graph.neo4j_user` | `neo4j` | Neo4j 用户名；production 必填 |
| `graph.neo4j_password` | 空 | Neo4j 密码；由部署 Secret 注入；production 必填 |
| `graph.cdc_latency_budget_ms` | `1000` | CDC 单事件预算，仅用于慢事件告警与统计 |
| `graph.daily_snapshot` | `true` | 快照配置开关；当前无定时调度器，工具需外部触发 |
| `graph.temporal_edge_default_ttl_days` | `3650` | 时序边默认保留天数配置；当前后端未自动按 TTL 清理 |

环境变量覆盖沿用 `AEGIS__<SECTION>__<KEY>`，例如 `AEGIS__GRAPH__BACKEND=nebula`、`AEGIS__GRAPH__NEBULA_HOSTS=graphd1:9669,graphd2:9669,graphd3:9669`。仓库 `config/deployment/d1_center_private_cloud.yaml`–`d4_airgap.yaml` 均设置 `graph.backend: nebula`；`config/settings.yaml` 本地默认仍为 `memory`。

启动与初始化事实：

- `PlatformApp.bootstrap()` 通过容器构造 `graph_store`；`start()` 启动 `graph_cdc`。Nebula 在首次读／写前自动惰性 `ensure_schema()`；Neo4j 同样通过 `_lazy_ensure` 在首次读／写前自动初始化。
- Nebula 的 `ensure_schema()` 连续调用幂等（测试验证第二次不重复 DDL）；Neo4j 的 `ensure_schema()` 同样幂等（`IF NOT EXISTS` + 进程内标记）。Neo4j 关系 `edge_id` 唯一约束要求服务器 ≥ 5.7，部署前需确认版本。
- 快照工具示例：

```text
python -m campus_aegis.graph.snapshot_tool export --dir var/graph/snapshots
python -m campus_aegis.graph.snapshot_tool restore [--force] var/graph/snapshots/graph-snapshot-XXX.json
python -m campus_aegis.graph.snapshot_tool verify --with-store var/graph/snapshots/graph-snapshot-XXX.json
```

## 运行状态

| 入口 | 暴露内容 | 说明 |
|---|---|---|
| `/health` 的 `graph` | `backend`、`nodes`、`edges` | 通过 `node_count()`／`edge_count()` 真实读取后端；Nebula 会触发惰性 Schema 初始化 |
| `/ready` | 组件装配状态 | `graph_store` 只表示构造成功；**不探测图服务器连通性或认证**，不能当作后端就绪探针 |
| `/graph/snapshot` | `store.snapshot()` | 统计式计数与标签／关系分布，不返回明细 |
| `/graph/query` | `store.query()` 或 `store.subgraph()` | 只读查询；可返回 `query_ms` |
| `CdcGraphWriter.stats()` | `handled`、`written`、`slow`、`errors` | 通过 `aegis ingest`／演示 CLI 等读取，`/health` 未汇总 |
| `Neo4jGraphStore.stats()` | `queries`、`writes`、`failures`、`nodes_upserted`、`edges_upserted`、`edges_closed` | 进程内计数，未接入 `/health`；非持久化 |
| `NebulaGraphStore.stats()` | `queries`、`writes`、`failures`、`timeouts`、`session_acquire_timeouts`、`session_release_failures`、`dirty_sessions_skipped`、`close_label_skipped`、`close_rank_skipped` | 进程内计数，未接入 `/health`；非持久化 |
| `SubGraph.query_ms` | 子图实测耗时 | 仅记录本次调用耗时，不是 P95／吞吐指标 |

## 实测

2026-11-17，本地 Windows 验证环境终态回归：

- 环境：Python 3.11.0（项目 venv）；`nebula3-python 3.8.3`、`neo4j 6.4.1`；未安装 Docker（`docker` 命令不存在），WSL 无已安装 Linux 发行版；`dist.neo4j.org` 下载端点返回 **HTTP 403**，无法取得 Neo4j 服务端分发包。
- 全量 Python：**632 passed，31 skipped，0 failed**；`ruff check src tests` **0 违规**。
- 图相关套件：**157 passed，10 skipped**。
  - `tests/test_graph_nebula.py` **97 passed**：Schema 幂等、UPSERT 语句／JSON 属性／edge_id 先查与递增分配的 rank、时序边共存、关闭边与跳过计数、节点／邻接／子图解析、清洗器转义向量（撇号/反引号/注释夹带）、单语句与起始白名单、写关键字黑名单、`LIMIT/SKIP` 拒绝与硬上限追加、参数化、计数、逐条批量写、keyset 分页（乱序丢弃计数/无进展检测）、客户端超时与池归属、外来 tag 跳过、生产 3 graphd（去重）与凭据校验、惰性导入与关闭。
  - `tests/test_graph_neo4j.py` **56 passed**：Cypher 翻译、`MERGE`／`edge_id` 唯一约束语义、单语句原子合并（props `+=` 与证据过滤并集表达式断言）、端点必须存在、Schema 约束／索引、批量 UNWIND、清洗器转义向量、只读单语句与事务超时、`LIMIT/SKIP` 拒绝、keyset 分页（解码失败报错/去重）、计数／统计式快照、配置与错误映射。
  - `tests/test_graph_snapshot.py` **31 passed**：流式导出、逐标签／逐类型计数核对、时间规范化的 `content_hash`（naive/aware/多时区一致）、append-only 清单与文件锁（并发导出 4 线程无丢失、锁清理）、篡改拒绝、恢复往返与幂等（force 不重写）、`.restore-in-progress`、CLI 端到端。
  - `tests/test_graph_guards.py` **22 passed**：production 禁止 memory 图（工厂／bootstrap／start）、持久化后端放行、健康降级／启动回滚／资源释放、`upsert_many` 契约、`iter_*` 兜底一致性与 hops 边界。
  - `tests/test_graph.py` **7 passed**：Schema 计数、时序 IP 历史、子图、CDC 事件写入、memory/sqlite 边合并语义。
  - `tests/test_graph_integration.py` **10 skipped**：5 项 NebulaGraph + 5 项 Neo4j 真实服务器集成，均因未配置 `AEGIS_TEST_NEBULA_HOSTS`／`AEGIS_TEST_NEO4J_URI`。
- 上述 Nebula／Neo4j 契约与语句翻译测试使用**注入假件**：假连接池／假会话／假 `ResultSet`、假 Neo4j 驱动与假记录。它们只证明语句翻译、结果解析、配置校验、生命周期与错误映射，**不证明真实服务器协议兼容、持久化行为、认证、时延或吞吐**。10 项真实服务器集成测试保持环境门控并实际跳过，未用假件结果冒充真实集群验收。

## 尚未验证

- 真实 NebulaGraph 集群（Linux／Docker）与真实 Neo4j 服务器上的 Schema 初始化、写入、时序关闭、子图、keyset 分页、快照与认证；本机无 Docker、无 WSL Linux 发行版，Neo4j 分发端点 403。
- `AEGIS_TEST_NEBULA_HOSTS`、`AEGIS_TEST_NEO4J_URI` 门控的 10 项真实服务器集成测试；`AEGIS_REQUIRE_GRAPH_TESTS=1` 在 CI 中强制真实集群回归，本机未启用。
- 5000 TPS 边更新、3 跳子图 P95 ≤300ms、并发写入与连接池容量；仅实现写入路径与耗时记录，未压测。Nebula 的 FETCH-合并-UPSERT 非事务，跨进程同微秒的时序边 rank 竞争与并发增量丢失未在真实集群验证。
- CDC 秒级端到端时延（`cdc_latency_budget_ms=1000`）、事件积压、重放与背压；当前逐条写入且未批量聚合。
- 快照上传 MinIO(WORM)、immudb 锚定、远端保留与篡改证明；当前只有本地 append-only `SHA256SUMS` 基线。
- 亿边级导出的 `content_hash` 计算仍在内存中累计节点/边记录（O(N) 峰值内存），大图导出需换磁盘外排序或流式哈希合并；Nebula 分页但非 MVCC 快照，Neo4j 明细也按 keyset 分页。

- 真实故障演练：graphd 节点下线、Neo4j 主从切换、网络分区、认证失效、磁盘／内存耗尽、写超时与重试。
- Neo4j 服务器 ≥ 5.7 的关系 `edge_id` 唯一约束在目标生产版本的可用性与迁移行为。
- 只读查询的严格授权：文本层关键字／白名单拒绝不是完整解析器，独立只读账号未接入；`max_rows` 是应用层硬上限，不是数据库配额。
- NebulaGraph TLS／mTLS 与生产认证集群；当前只校验用户名密码配置，未在加密链路上运行。
- 7×24 长稳、跨实例并发、容量规划与运维备份恢复演练。
