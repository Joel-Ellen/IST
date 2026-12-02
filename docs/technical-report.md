# CampusAegis 校园智盾 — 技术报告

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.0（2026-11-19） |
| 文档属性 | **内部技术报告**；不是验收报告，不构成交付签核 |
| 依据 | 本仓库代码、857 项全量回归、`var/local-lab/` 与 `var/eval/` 实测证据 |
| 对外口径 | 可用于内部技术演示与联调；不得将模拟数据、合成评测或单机实验引用为校园现场验收结果 |

---

## 摘要

CampusAegis（校园智盾）是面向校园资产识别与安全防护的 AI 智能体平台。当前代码已覆盖设计方案
§4–§9 的主要构件：数据采集与接入、图谱与 CDC、资产识别、检测与攻击链、风险评估、零信任决策、
审批与三类 PEP 处置、审计链、LLM/RAG、北向 API 与工作台，以及部署与发布工具。

**当前可以确认的能力：**

- 平台端到端流程在真实中间件上跑通：Kafka 三副本/TLS/mTLS/ACL、PostgreSQL outbox 恢复、
  NATS 指令通道、Keycloak 身份、Cilium 数据面隔离、immudb 审计锚定、Milvus + BGE-M3 检索、
  Presidio 中英文脱敏。
- D1–D4 四种部署模式在单节点 Kubernetes（kind）中实际启动 API/Worker，Pod 删除后约 14 秒恢复；
  D1 三副本删除一台期间 Service 采样零失败。
- 一个**用模拟数据还原真实校园结构**的一键演示环境已落地：600 台设备、11 栋楼、真实分区/VLAN/
  端口命名、影子设备、识别历史、审批与审计链，可通过工作台按角色完整演示。

**当前不能确认的能力（必须如实说明）：**

- **M1 资产识别未达标**：UNSW 2016 设备留出集上仅 38.5%–40.03% 准确率（macro-F1 0.53），
  远低于 ≥95% 目标；校园真实台账与标注真值尚未提供。
- **真实外部系统未全部验收**：PacketFence 真机、vLLM/7B 服务、NetApp、真实校园 Wazuh 集群、
  生产整栈合体启动、跨机故障域与长稳均未完成。
- **模拟数据不等于现场数据**：演示环境、12,000 台模拟台账、合成 PII 语料与攻击剧本均明确标注
  `synthetic` / `acceptance_eligible=false`。

---

## 1. 项目定位与交付边界

### 1.1 目标

平台围绕两条闭环构建：

1. **资产闭环**：多源采集 → 实体锚定 → 图谱 → 四模态识别 → 人工确认/更正 → 台账与报告；
2. **安全闭环**：检测 → 攻击链/风险 → 信任评分 → 审批 → PEP 处置 → 验证/回滚 → 审计锚定。

### 1.2 三条结论

1. **工程链路已具备可演示、可联调的完整度**（真实服务、真实协议、真实回归）；
2. **算法指标尚未达到任务书阈值**（M1 最突出），且缺少校园真实数据，不能宣称识别效果；
3. **B/C 类环境验收仍有多项 `not_run`**，当前成果属于"平台可运行"，不是"项目已验收"。

---

## 2. 总体架构

### 2.1 逻辑架构

```mermaid
flowchart LR
    subgraph 数据源
        S[Suricata/Wazuh/NetBox<br/>ITSM/EPSS/NVD/TAXII<br/>syslog/HTTP]
    end
    subgraph 采集层
        ING[Ingestion Pipeline<br/>游标 / 重试 / 限流 / 脱敏 / 质量门]
        EV[Evidence Store<br/>outbox 持久化]
    end
    subgraph 平台层
        BUS[Kafka 事件总线<br/>RF3/TLS/mTLS/ACL]
        NATS[NATS 指令总线<br/>请求应答/截止时间]
        GRAPH[(Graph Store<br/>memory/sqlite/nebula/neo4j)]
        DET[检测: L2 行为/隧道/APT]
        RISK[风险: MulVAL/Wazuh/无害验证]
        AGENT[多智能体 + LLM/RAG<br/>引用核验/报告]
        PDP[Casbin PDP]
        APPR[审批: L2 值班 / L3 双签]
        PEP[PEP: PacketFence / Cilium / OpenZiti]
        AUDIT[审计链<br/>Merkle + immudb + ClickHouse]
    end
    subgraph 接口层
        API[FastAPI /api/v1]
        UI[React 工作台<br/>资产/大屏/任务/证据/审批/审计/图谱]
        IDP[Keycloak<br/>OIDC/内省]
    end
    S --> ING --> EV
    ING --> BUS
    BUS --> DET --> RISK --> AGENT
    DET --> GRAPH
    RISK --> GRAPH
    AGENT --> APPR --> PEP
    PDP --> API
    IDP --> API
    API --> UI
    APPR --> AUDIT
    PEP --> AUDIT
    EV --> AUDIT
```

### 2.2 部署模式

| 模式 | 定位 | 本机验证状态 |
|---|---|---|
| D1 中心私有云 | 全量能力、中心化数据与算力 | local 档在 kind 实际启动；production 档启动仍被缺少完整依赖接线阻断 |
| D2 中心 + 边缘 | 中心协同、边缘自治 | local 档实际启动；边缘生产拓扑未验证 |
| D3 混合云 | 中心 + 云侧弹性 | local 档实际启动；云侧生产拓扑未验证 |
| D4 气隙 | 全内网、无出域流量 | local 档实际启动；气隙离线模型/依赖未完成整栈验证 |

### 2.3 技术栈

| 层面 | 选型 |
|---|---|
| 语言/运行时 | Python 3.11，FastAPI，Pydantic v2 |
| 事件总线 | Kafka（confluent-kafka），Core NATS |
| 存储 | SQLite（开发/单机）、PostgreSQL（outbox）、NebulaGraph/Neo4j（生产图）、Milvus（向量） |
| 身份/权限 | Keycloak OIDC、本地 scrypt 用户、Casbin PDP |
| 安全处置 | PacketFence CoA、CiliumNetworkPolicy、OpenZiti |
| 模型 | LightGBM（L1 基线）、IsolationForest（L2）、Spark MaaS / vLLM / ONNX BGE-M3 |
| 前端 | React 18、Ant Design 5、AntV G6、Vite |

---

## 3. 代码组织与运行方式

```
src/campus_aegis/
  ingestion/       12 类适配器、游标、HTTP/syslog、脱敏、质量门、pipeline
  evidence/        脱敏证据库、outbox、引用核验
  platform/        容器装配、Kafka/NATS 总线、任务、数据库、发布与部署检查
  graph/           store 抽象、memory/sqlite/nebula/neo4j、CDC、锚定、快照
  fingerprint/     四模态、影子发现、识别服务、模型制品
  training/        数据准备、特征、契约检查
  eval/            指标、评测运行器、校园场景、事故剧本、PII 评估
  detection/       L2 行为基线、隧道检测、APT 狩猎
  risk/            MulVAL、无害验证、Wazuh、风险管道
  zerotrust/       信任评分、PDP、审批、SOAR、PEP
  compliance/      审计链、immudb、ClickHouse 对账、报告、脱敏
  llm/             providers（cloud/vllm/edge/local）、RAG、安全核验
  agents/          多角色编排、MCP 工具、检查点
  api/             FastAPI 路由、中间件、会话、OIDC
frontend/src/      Dashboard/Asset/Task/Evidence/Approval/Audit/Graph/Login
tests/             857 项自动化回归
scripts/           本机联调、演示环境、Kafka/Wazuh/Cilium/OpenZiti 实验脚本
```

**配置体系**：`config/settings.yaml` + `config/deployment/d1–d4.yaml` + `AEGIS__*` 环境变量覆盖；
`runtime_profile=local` 强制内存/桩后端以便无中间件运行，`production` 启用真实依赖与安全护栏
（如 Kafka TLS 强制、Presidio 假名化密钥必填、OIDC issuer 必须 HTTPS）。

**运行入口**：

```bash
python -m campus_aegis.cli serve --host 127.0.0.1 --port 8080   # API
python -m campus_aegis.worker                                 # 后台任务 Worker
cd frontend && npm run dev                                    # 工作台
```

---

## 4. 核心子系统

### 4.1 资产识别（M1/M2/M3）

#### 4.1.1 数据与标签

- 真实数据：UNSW 2016 IoT 流量，官方清单提供设备名称/MAC；
- 准备集：`datasets/prepared/unsw2016-full-device-heldout-v1`，14,869 个窗口、54 维特征、
  **17 个物理设备**、3 个校园功能类（security_camera / office_mobile_terminal / generic_iot_sensor）；
- 划分方式：**设备级留出**（train/dev/test 不共享物理设备），避免设备泄漏；
- 标签口径：设备名称/MAC 来自官方清单，校园三类是人工功能映射，**不是校园资产台账真值**。

#### 4.1.2 基线结果（不达标）

| 指标 | 结果 |
|---|---|
| 测试准确率 | **38.5% – 40.03%** |
| macro-F1 | **0.53** |
| 目标 | ≥95% |
| 模型 | LightGBM 基线（`var/models/l1-baseline-unsw-20261118`） |

结论：当前模型与数据口径下 M1 **不达标**；该结果已固定版本，不因后续数据修复而改写。

#### 4.1.3 判别特征与模态缺口

对基线数据的分析表明"信号存在但决策/模态失配"：

| 发现 | 数值 |
|---|---|
| 最强单特征 AUC | `flow_duration_max` **0.971** |
| 次强 | `up_down_byte_ratio` 0.916；15 个特征 AUC ≥ 0.7 |
| 二类模型排序能力 | AUC **0.959** |
| 默认阈值准确率 | 0.410；阈值调优后 **0.62** |
| 模态可用率 | xstat 100%、xfreq 100%、**xprobe 0%、gcorr 0%**（修复前） |

已完成的修复与边界：

- **gcorr**：原始数据含对端 IP 与时间戳，但准备程序未生成 `peer_stats`。已修复并用真实元数据
  重建 `datasets/prepared/unsw2016-real-gcorr-v2`（14,869 窗口全部有非空关联图）。这是
  流起始共现图，受窗口内 128 流截断，不是完整 FlowPrint；
- **xprobe**：现有包元数据无法还原主动探测，已生成独立 sidecar
  `datasets/simulated/probe-scenarios-v1`（14,869 条，`synthetic=true`，不读取类别标签），
  仅用于链路验证，**不是真实响应分布**；
- 上述修复后**尚未重新训练并冻结评测**，因此不产生新的 M1 准确率结论。

#### 4.1.4 跨来源验证与契约门控

- **HomeMole**（独立于 UNSW）：65,609 包，小白摄像头 31,281 包、Sony 手机 29,652 包；
  转换出 65,521 条 IPv4 元数据并生成 12 个 15 分钟窗口；
- 发现**特征方向语义反转**：跨来源输入会让摄像头以高置信度误判。已实现
  `aegis model contract-check` 自动检查特征方向/契约，并阻断直接推理；
- **MUDactivity** 40,650 条流与本地 UNSW 归档存在 9,662 条候选重叠（8 个型号，MAC+对端 IP+
  起始秒），因此暂不纳入独立测试集；包级去重未完成。

#### 4.1.5 识别服务与人工闭环

- 识别结果写入识别历史库，资产节点投影 `asset_type`、`identification_confidence`、
  `identification_id`、`needs_human_review`；
- 支持人工**确认 / 更正 / 撤销**，追加保存历史，导出 CSV/JSON 供标注复核；
- 每条识别绑定证据编号，引用核验失败会转人工/降级。

#### 4.1.6 结论

M1 未达标是**数据、标签口径与模态缺失叠加**的结果，不能证明"模型实现无问题"，也不能证明
"补齐数据必然达标"。在校园真实台账与标注到位前，任何识别准确率数字都只能视为联调结果。

### 4.2 图谱与 CDC

| 能力 | 实现 |
|---|---|
| 后端 | memory / sqlite / nebula / neo4j；统一规范合并语义 |
| 边 rank | Nebula edge_id 先查 + 微秒/max+1 分配，避免 crc32 冲突 |
| 查询护栏 | 单语句、白名单动词、禁用 CALL、拒绝 LIMIT/SKIP、`MAX_SUBGRAPH_HOPS=10` |
| 分页 | `iter_nodes` / `iter_edges` keyset 分页 |
| 快照 | 流式 export/restore/verify；append-only SHA256 清单 + 文件锁 + content_hash |
| CDC | NetBox 删除日志 → `netbox_ledger_status=deleted`，保留资产与观测证据 |
| 实体锚定 | `EntityAnchor` 稳定身份键 + 时序 IP 边（DHCP 换 IP 不改主键） |

生产 Nebula/Neo4j 驱动已实现并通过契约测试，但**真实集群验收未完成**（本机无生产图集群）。

### 4.3 采集与接入

- **12 类适配器**与统一解析契约；持久化游标支持 timestamp/sequence/opaque 且单调推进；
- `PollingRunner` 提供 at-least-once 编排，失败不提交位点；HTTP 基类支持重试退避、429/5xx、
  限流不排队、Bearer/Basic/API Key、分页同源校验、`trust_env=False`（不信任系统代理）；
- syslog 接收器支持 RFC5424/3164；
- 连接器：NetBox、ITSM、EPSS、NVD、TAXII；Suricata EVE 离线导入；
- 批量证据 `register_many` / `deliver_many`，吞吐由 14.8 条/s 提升到约 **2,171 条/s**（单机批量基准）。

真实服务联调（隔离本机）：

| 系统 | 实测 |
|---|---|
| NetBox 4.4.6 | 只读 Token 分 3 页读 3 台合成设备，写入 403；增量窗口仅返回变更+边界；未来窗口为空；删除日志 1 条 → CDC 标记 deleted |
| Suricata 7.0.3 | 离线回放合成 UDP pcap，真实 EVE 日志 3 行 → 项目发布 1 条告警，0 拒绝 |
| Wazuh Manager 4.9.2 | HTTPS 证书校验；1 代理、1 SCA 策略、47 条失败检查 → 47 条风险评估 |
| Wazuh Indexer 4.9.2 | 安全插件；匿名 401、只读写入 403；1,001 条合成漏洞分页零缺失 |
| EPSS/NVD | EPSS 真实外网 100 条 CVE 验证通过（历史批次） |

修复的真实兼容问题：NetBox Token 认证、`last_updated__gte`、`next` 绝对链接同源、完整分页后
才推进游标、数字 ID 进入事件键的类型错误、删除日志独立游标。

**未验收**：真实校园在线采集、NetApp、SNMP/RADIUS/DHCP、生产 TLS 与大规模并发。

### 4.4 事件总线与可靠性

#### 4.4.1 Kafka

- 拓扑：3 个 KRaft 节点、24 分区、RF=3、minISR=2、`acks=all`、幂等生产；
- TLS：业务 listener 与 CONTROLLER listener 均为 SSL；三节点独立证书；控制器要求客户端证书；
- mTLS/ACL：StandardAuthorizer + `allow.everyone.if.no.acl.found=false`；writer/reader/outsider
  三份独立证书，均非 super user；
- 负向验证：跨主题写入、reader 写入、outsider 写入均 `TOPIC_AUTHORIZATION_FAILED`；
  越权消费组 `GROUP_AUTHORIZATION_FAILED`；删除主题被拒（共 5 项）；
- 项目 `KafkaEventBus` 使用 production 设置与受限 writer 证书成功发布并由 reader 读回；
- 故障：双节点停机时探测写入 `_MSG_TIMED_OUT`；恢复后 24/24 分区 ISR=3，300 条已确认消息全部读回。

**范围限制**：单机联合 broker/controller；未做 SASL、跨机故障域、生产 CA 生命周期；
**未在开启 ACL 的同一轮重复故障与容量测试**（安全性、故障恢复分别验证）。

#### 4.4.2 Outbox 与恢复

- 证据库登记事件时先落 outbox（`pending`），Kafka 不可达则保留；
- Worker `--once` 自动领取并投递，状态变 `sent`；消费端按 event_id 对账恰好一次；
- SQLite 与 PostgreSQL（SCRAM）两种证据库均实测；
- 生产长跑轮询与确认丢失导致的重复场景未验收。

#### 4.4.3 容量

- 原始 Kafka：6,600 条 1 KiB 消息全部确认，零缺失/重复；确认延迟 p50/p95/p99 =
  **15 / 16 / 109 ms**；
- 应用采集 → PostgreSQL outbox → Kafka：6,000 条合成告警，**136.70 条/s**（43.891 s），
  零缺失、零重复、零拒绝；已超过日 500 万事件折算的 57.87 条/s 均值门槛；
- 优化点：同步发布 producer `linger.ms=0`，保留 `acks=all` 与幂等；
- 边界：同机短测、合成数据，**生产长稳与跨机容量未验收**。

#### 4.4.4 NATS 指令总线

- Core NATS 实现发布确认（flush）、请求/应答、端到端截止时间、无响应者错误分类；
- 生产档 TLS + 令牌认证，真实 nats-server 上 4 项线级测试通过（发布确认、请求应答、
  无响应者、事件头保留）；6 项集成测试与断连/重连演练通过；
- 集群模式、跨机 NATS 与真实远端 PEP 未验收。

### 4.5 检测与攻击链

- **L2 行为基线**：序列级与设备级 IsolationForest，可训练、可持久化；
- **隧道检测**：DNS / ICMP / HTTPS 异常通道；
- **APT 狩猎**：内存取证查询、假设 SOP；
- **攻击链演练**：6 条告警按共享战役证据聚类为 1 条 **6 阶段攻击链**，威胁乘积超阈值 →
  APT 判定 → 事件生成；关联 CVE 风险与处置剧本；
- 真实 Suricata 离线告警已进入采集管道。

未验收：真实签名引擎（KAIROS/HOLMES/CAPTAIN）、真实流量盲测、误报校准、20 组跨域剧本。

### 4.6 风险评估

| 能力 | 实现与验证 |
|---|---|
| MulVAL 本地攻击图 | hacl/inZone/vulExists 事实 → 多跳路径、what-if；真实 MulVAL/XSB 未接入 |
| 无害验证 | 只读原语规划、破坏性载荷拦截、WAF 误报判定、执行器注入与审计 |
| Wazuh | Manager 4.9.2 SCA 47 条失败 → 47 条评估；Indexer TLS 1,001 条分页零缺失；来源不可达降级不阻断 |
| 漏洞情报 | EPSS/NVD/KEV；CVE 匹配与 EPSS 更新 |

未验收：真实 Wazuh 集群字段/多节点、SBOM 与版本匹配、300 CVE 对照、专家等级金标准。

### 4.7 零信任、审批与处置

#### 4.7.1 PDP 与身份

- PDP（本地 `MemoryPdp` / 生产 `CasbinPdp`）加载同一份 `config/policies/casbin_policy.csv`，
  **默认拒绝 + deny 优先**；
- 角色：orchestrator / scout / assessor / sentinel / responder / auditor；菜单可见性与后端
  强制点使用同一策略；
- 修复：任务页实际读取 `/api/v1/jobs`，菜单可见性此前按 `/api/v1/tasks` 计算，导致
  "有菜单打不开页"；现已对齐并补充 orchestrator/sentinel 的 jobs 只读策略；
- 本地档（`auth_mode=disabled`）无会话主体时菜单全部可见，由后端强制点兜底；
- 生产档支持 token 直连与 Keycloak OIDC 内省。

#### 4.7.2 审批

- L2 值班确认（限时）、L3 双人签核（同人不重复计签，满 2 人放行）；
- 审批请求与结论持久化（SQLite/PostgreSQL），跨重启可见；
- 护栏：核心教务/科研资产仅阻断攻击源会话；
- 审批放行到执行目前仍需上层编排触发，端到端自动化未验收。

#### 4.7.3 三类 PEP

| PEP | 已验证 | 未验证 |
|---|---|---|
| PacketFence | 真实 HTTP 客户端：读原 VLAN → 重分配 → 回滚/验证；线级回环测试 | **真实设备**、版本差异、权限与生效时延 |
| Cilium | 真实 K8s API + CNP CRD；单节点数据面隔离与回滚；HTTPS + 命名空间级 RBAC；resourceVersion 409；UID 前置条件；默认仅允许 kube-dns TCP/UDP 53 | 跨节点、生产拓扑、数据面长稳 |
| OpenZiti | 2.0.8 真控制器：会话吊销 18.217 ms → 查询 404；OIDC IDENTITY 吊销记录 20.626 ms | **持续隔离未达成**：旧连接在 4 s 仍可通信、14 s 超时，重新认证仍成功；回滚不可逆（`not_implemented`） |

Cilium 关键实测（单节点 kind + 合成 Pod）：

- 策略下发后 Pod 间 HTTP 请求超时，回滚后恢复；API 操作约 **0.3–0.6 s**（视轮次）；
- 同一 ServiceAccount 读取 `kube-system` Secrets 返回 **403**；
- 修改前审计检查点 `prepared` 写入失败会阻止下发；`applied` 快照可跨进程重开读回。

#### 4.7.4 处置验证

- 生产档要求工具执行成功 **并明确返回 `observed`**；缺工具、模拟响应、`simulated=true`、
  缺少观测值均判失败；
- `net.check_reachability` 支持真实 TCP 探测：连接成功 `reachable`，明确拒绝 `unreachable`，
  其余超时/网络错误 `unknown`；回环实测通过；
- 尚缺能返回 `denied` 语义的真实隔离探测器，因此"策略隔离生效"不能由 TCP 可达性单独推断。

### 4.8 审计与合规

#### 4.8.1 审计链

- 哈希链 + Merkle 根；`database` 后端持久化；`/audit` 列表、`/audit/verify` 完整性校验、
  SSE 实时流；
- **immudb 1.9.7**：`safeset`/`safeget` 均返回 `verified:true`；应用运行时把记录 SHA-256
  摘要锚定到 immudb，重开数据库可校验同一锚；
- 故障行为：immudb 不可达时**拒绝新增审计记录**，已有记录保持完整，完整性检查明确报告
  "外部锚未校验"；
- 打包镜像内置固定版本 immuclient（非 root UID 10001），API 与 Worker 均复测通过；
- **ClickHouse 24.3**：摘要副本对账，支持缺项检测、幂等重放、同 ID 冲突摘要检测；
  1,001 条记录 Worker 对账 **78.816 s**，两端一致；每日作业按 UTC 日期去重；
- 边界：应用库与 immudb **无原子提交**（提交失败可能留下孤立锚）；整库截断检测、
  immudb 交易证明导出、生产长周期调度未完成。

#### 4.8.2 数据脱敏

- Presidio Analyzer 真实服务；英语与中文 `zh_core_web_sm 3.8.0`；
- 跨容器与 Kubernetes 跨 Pod 验证（独立 API Pod 通过 Service DNS 调用 Analyzer）；
- 采集链路**失败关闭**：Analyzer 不可达时报错，outbox 与发布均为 0；
- 修复：中文模型把字段名 `title` 误判为人名导致质量门拒收；现仅对少量固定结构键豁免，
  字段值与未知键继续脱敏，证据层二次扫描使用同一规则；
- 中文 PII 评估（25 条合成语料）：**precision 1.0000、recall 0.8033、F1 0.8909**，
  49 TP / 0 FP / 12 FN，负样本误报 0；剩余漏检均为姓名；
- 边界：语料为合成，**不是校园真实文本精度**；需真实脱敏文本与人工标注重新评测。

### 4.9 LLM、智能体与 RAG

- **云端**：Spark MaaS v2（`spark-x2.6-4b`），真实调用验收；`thinking=disabled`，
  `max_completion_tokens`，严格 JSON；云端密钥只经环境变量注入；
- **本地**：vLLM（72B 预期）与边缘 7B 的 OpenAI 兼容真实客户端（结构化输出、气隙允许、
  不信任环境代理）；**真实 vLLM/7B 服务未部署验证**；
- **引用核验**：证据存在/摘要完好/摘录匹配、规则存在、外部原文标注 `structural`；
  失败转人工，降级不阻断；
- **报告**：GraphRAG 段落必须通过引用核验才进入报告；模板三态显示与审计字段已修复；
- **本地 RAG**：特征哈希向量 + BM25 RRF + Louvain 社区摘要；
- **BGE-M3 + Milvus**：官方 ONNX 模型（1024 维）实测，相关中文文本余弦 **0.892302**，
  无关 **0.338717**；Milvus 2.4.23 真实索引/检索通过，`aegis index-knowledge` 连续两次
  upsert 幂等，查询命中预期文档；远程嵌入端点校验条数/维度/有限值；
- 边界：BGE-M3 在 Windows CPU ONNX Runtime 运行，Milvus 单节点；BGE-M3 + Milvus 与
  vLLM 的联合生产链路未验收。

### 4.10 API、身份与前端

- FastAPI，前缀 `/api/v1`；中间件统一 trace、鉴权、CSRF、同源校验、逐请求审计、指标埋点；
- **Keycloak 26.8.2**：令牌内省校验 issuer/aud/exp/role；HTTPS 支持受信 CA；
  有效令牌 200、无效 401、越权 403；
- **浏览器 SSO**：授权码 + S256 PKCE + state cookie；回调签发本地会话，会话 TTL 不超过
  访问令牌；真实 Edge 浏览器完成 HTTPS 登录、资产访问、退出后 401；
  Cookie 为 `Secure`、`HttpOnly`、`SameSite=Strict`；
- 本地用户：scrypt、无默认账号、连续失败锁定；
- 前端：React 18 + Ant Design 5 + AntV G6；8 个页面（资产/大屏/任务/证据/审批/审计/图谱/登录）；
  菜单由 `/auth/permissions` 按 PDP 裁剪，后端仍强制；
- 生产域名与正式证书链的 HTTPS 回调仍待验收（当前为本机自签名临时证书）。

### 4.11 运维、部署与发布

| 能力 | 状态 |
|---|---|
| 镜像 | API 与 Worker 非 root（UID/GID 10001）；seccomp/能力满足 restricted PSA |
| D1–D4 启动 | kind v0.27.0，四命名空间 API/Worker rollout 成功；Service 内 `/ready`、`/health` 模式一致 |
| Pod 恢复 | 单副本 D1–D4 分别 14.031/14.375/14.016/14.250 s；D1 三副本 13.922 s，采样零失败 |
| 部署检查 | `aegis deploy check --mode ...` 逐模式就绪检查（外部依赖如实 unverified） |
| 备份恢复 | `aegis backup create|verify|restore`（SQLite 快照 + 图 + 模型 + 配置 + 哈希清单） |
| 发布包 | `aegis release build|verify`（wheel/前端/配置/部署/文档 + SHA256SUMS） |
| 容量基线 | `aegis bench`（单机参考，不是集群容量结论） |
| 运维手册 | `docs/operations-manual.md` |

**未验收**：四种生产拓扑整栈启动（依赖合体）、滚动升级、PostgreSQL PITR、跨机与长稳。

---

## 5. 模拟校园环境与演示系统

### 5.1 设计目标

用**模拟数据还原真实校园结构**，支撑工作台演示与全链路联调，同时严格区分"演示"与"验收"。

### 5.2 数据模型

- **11 栋楼宇/区域**：图书馆、第三教学楼、实验楼、行政楼、学生宿舍 1–3 栋、体育馆、食堂、
  数据中心机房、校门；含楼层与真实用途房间；
- **分区/VLAN**：教学 10.10 / 办公 10.20 / 宿舍 10.30 / 后勤 10.40 / 安防 10.50 /
  实验 10.60 / 数据中心 10.70；
- **端口命名**：`SW-<楼宇>-<楼层>-<交换机>/Gi1/0/<端口>`，同一端口同一时刻仅一台设备；
- **10 类资产**按用途落位；设备显示名如 `CAM-图书馆-3F-0123`、`ACS-校门-1F-0001`；
- **影子设备约 6%**：私接路由/AP/未知摄像头/个人 NAS，显示为 `未登记-私接路由-0163`；
- **台账覆盖 97%**：模拟 NetBox 不完整；计划内上线带变更工单；
- 确定性生成：同 seed 同结果；物理组=单设备，train/dev/test/blind 无设备泄漏。

### 5.3 一键演示环境

```powershell
.\scripts\start-demo.ps1
```

自动完成：

1. 隔离存储 `var\demo\`（不污染工作区主库）；
2. 随机密码 + 4 个演示账号（`demo-scout/responder/auditor/orchestrator`）；
3. 灌入 600 台模拟设备（`aegis scenario seed`，同 seed 幂等）；
4. 启动 API `127.0.0.1:18089` 与前端 `127.0.0.1:18090`；
5. 就绪检查后打开浏览器；`-Stop` 停止、`-Reset` 重建。

演示环境关键设计：

- **指标台账隔离**：`var\demo\metrics-actuals.json`；19 项验收指标显示"未打点"，
  避免把历史合成评测误显示为达标；
- **资产字段完整**：名称、楼宇/房间、分区、VLAN、端口、IP、IP 历史；
- **审批与审计可演示**：2 条待批（L2 值班确认 + L3 双人签核）、持久化审计链；
- **诚实标注**：所有数据可识别为模拟；手册明确不得引用为验收。

### 5.4 实测（2026-11-19）

| 项 | 结果 |
|---|---|
| 资产 | 600 台，600 个可读名称，24 台有识别历史 |
| 资产详情 | 名称/类型/IP/楼宇/分区/VLAN/端口齐全，IP 历史 1 条，识别历史 1 条 |
| 影子设备 | `未登记-私接路由-0163`，无登记类型 |
| 图谱 | 设备 2 跳子图 23 节点/25 边；全图 1,930 节点/2,400 边 |
| 审批 | 2 条待批（L2 duty_confirm、L3 dual_human_sign），中文原因正常 |
| 审计 | 校验一致；登录/查询产生真实审计记录 |
| 指标 | 指标台账已隔离：M1 `actual=null`（未打点），未继承旧工作区的合成评测值 |
| 代理登录 | 经 Vite 代理登录 200，会话角色正确，600 台资产可读，Cookie 路径 `/api/v1` |

演示手册与剧本：[demo-runbook.md](demo-runbook.md)。

---

## 6. 测试与验证体系

### 6.1 测试分层

| 层级 | 方式 | 说明 |
|---|---|---|
| 单元测试 | pytest | 契约、算法、边界、错误路径 |
| 线级测试 | 回环 TCP/HTTP 桩 | 真实协议形态，不冒充真实服务验收 |
| 真实服务联调 | 隔离容器/本机服务 | Kafka/Postgres/NATS/Wazuh/NetBox/Cilium/OpenZiti/immudb/Milvus/Presidio |
| 门控集成测试 | `AEGIS_TEST_*` 环境变量 | 未配置外部服务时跳过，不伪造通过 |
| 端到端演练 | `scenario campus/incident` | 模拟数据全链路 |
| 全量回归 | `pytest -q` | 交付前基线 |

### 6.2 当前基线（2026-11-19）

```
857 passed, 34 skipped, 0 failed, 1 warning in 182.68s
```

- 日志：`var/tmp/verify/demo-env-regression.txt`；
- 跳过项均为未配置外部服务的门控测试（PostgreSQL DSN、Presidio 端点等）；
- `ruff check src tests scripts` 通过。

### 6.3 真实服务实测证据索引

| 领域 | 证据文件 | 关键结果 |
|---|---|---|
| Kafka RF3/TLS/容量 | `var/local-lab/rf3-9123f2f803/result.json` | 6,600 条零缺失；p95 16 ms |
| Kafka 双节点故障 | `var/local-lab/rf3-db3114b7f1/result.json` | 故障期超时，恢复 24/24 ISR，300 条对账 |
| Kafka 控制器 TLS | `var/local-lab/rf3-ed4b57fd93/result.json` | 三控制器证书正负验证 |
| Kafka mTLS/ACL | `var/local-lab/rf3-2f06fd662e/result.json` | 5 项越权全部拒绝 |
| 应用采集容量 | `var/local-lab/rf3-2152349d9e/result.json` | 6,000 条 136.70 条/s |
| outbox 恢复 | `rf3-1c513b3302` / `rf3-4519576d0d` | PostgreSQL/SQLite pending→sent，恰好一次 |
| K8s D1–D4 | `var/local-lab/kind-startup/*` | 启动、Pod 恢复 14 s 量级 |
| NATS TLS | `var/local-lab/nats-tls/result.json` | 4 项生产档线级测试 |
| Cilium 数据面 | `cilium-application-traffic-result.json`、`cilium-https-rbac-traffic.json` | HTTP 超时→回滚恢复；403 |
| OpenZiti 控制器 | `openziti-real-controller.json` | 18.217 ms，404 |
| OpenZiti 数据面 | `openziti-real-dataplane.json` | 4 s 残余、14 s 停止、可重认证 |
| Wazuh Manager | `wazuh-real-manager-risk.json` | 47 检查 → 47 评估 |
| Wazuh Indexer | `wazuh-real-indexer-tls.json` | 401/403、1,001 条零缺失 |
| NetBox 增量/删除 | `netbox-real-incremental.json`、`netbox-real-deletions.json` | 3 页、403 写、删除日志→CDC |
| immudb 运行时 | `immudb-runtime-smoke.json`、`immudb-audit-http.json` | 锚定校验、拒绝新增故障 |
| ClickHouse 对账 | `clickhouse-audit-volume.json` | 1,001 条 78.816 s 一致 |
| BGE-M3 + Milvus | `bge-m3-milvus-smoke.json` | 1024 维，命中 firewall |
| Presidio 中文 | `presidio-zh-k8s-smoke.json`、`presidio-ingestion-packaged.json` | 跨 Pod、失败关闭 |
| 中文 PII 精度 | `var/eval/pii-zh-real-analyzer-v2.json` | P=1.0、R=0.8033、F1=0.8909 |
| Suricata → 采集 | `suricata-ingest.json` | 3 行 → 1 告警 |
| 模拟校园演示 | 本次实测（见 §5.4） | 600 资产、2 审批、审计一致 |

### 6.4 未验证项

- 真实校园台账/标注真值；PacketFence 真机；vLLM/7B 服务；NetApp；
- 四种生产拓扑整栈启动与跨机故障域；
- 7×24 长稳、集群容量、跨机混沌；
- OpenZiti 持续隔离；真实 Wazuh 集群字段与全量同步；
- 真实中文 PII 精度（需校园文本与人工标注）；
- Kafka ACL 与故障恢复在同一轮的联合演练。

---

## 7. 验收状态矩阵（摘要）

| 能力 | 状态 | 说明 |
|---|---|---|
| 资产识别 M1 | ❌ 未达标 | 38.5–40.03%，macro-F1 0.53 |
| 影子发现 M3 | ⚠️ 模拟验证 | 五路差分链路通；真实标注未验证 |
| 图谱与 CDC | ⚠️ 部分 | 驱动/护栏/快照就绪；真实集群未验收 |
| 采集接入 | ⚠️ 部分 | NetBox/Suricata/Wazuh 真实联调；校园在线未验收 |
| 消息可靠性 | ✅ 本机 | RF3/TLS/ACL/outbox/容量；跨机与长稳未验收 |
| 检测/攻击链 | ⚠️ 模拟 | 剧本与算法就绪；真实流量盲测未做 |
| 风险评估 | ⚠️ 部分 | Wazuh/MulVAL/无害验证；真实靶场未验收 |
| 零信任/审批 | ✅ 本机 | PDP/持久化审批/双签；端到端执行编排未验收 |
| 处置 PEP | ⚠️ 部分 | Cilium 数据面通过；PacketFence 真机未验；OpenZiti 非持续隔离 |
| 审计 | ✅ 本机 | immudb/ClickHouse 1,001 条；长周期与整库截断未验 |
| LLM/RAG | ✅ 部分 | Spark/BGE-M3/Milvus 真实；vLLM 未部署 |
| 身份/前端 | ✅ 本机 | Keycloak + Edge SSO；生产 HTTPS 回调未验收 |
| 部署/发布 | ⚠️ 部分 | kind 启动/发布包/备份；生产拓扑未启动 |
| 演示环境 | ✅ 可用 | 模拟数据，非验收 |

---

## 8. 风险与限制

### 8.1 数据与指标风险

1. **M1 数据缺口**：缺失 xprobe 模态、标签为人工功能映射、可能存在标注噪声；
2. **合成数据边界**：演示台账、PII 语料、攻击剧本均为模拟，不能证明现场效果；
3. **跨来源分布偏移**：HomeMole 特征方向反转，已用契约门控阻断，但未解决根因。

### 8.2 工程与运行风险

1. **单机实验**：Kafka/Cilium/OpenZiti 等结果均为单机、合成负载，不覆盖跨机故障域；
2. **OpenZiti 隔离语义**：吊销不等于持续阻断，重新认证仍成功；
3. **双库一致性**：应用库与 immudb 无原子提交；
4. **环境依赖**：部分联调依赖 WSL/本地容器与代理；演示环境依赖 Windows 进程；
5. **生产依赖未合体**：各服务分别验证，尚未在同一生产档中完整接线启动。

### 8.3 安全与合规风险

1. 演示密码存放于本机 `var\demo\credentials.json`，仅限本机演示；
2. 外部服务凭据均通过环境变量/私有目录注入，未写入仓库；
3. 生产需更换正式 CA、SASL/ACL、密钥管理与审计密钥轮换。

---

## 9. 后续路线图

### P0（决定能否验收）

1. 获取校园真实台账/标注真值，冻结独立测试集；
2. 补齐 xprobe 真实采集，重新训练并完成 M1 冻结评测；
3. 生产整栈合体启动（Keycloak/PostgreSQL/Kafka/NATS/Milvus/immudb/Presidio 同一生产档）；
4. PacketFence 真机下发/回滚/时延验收；
5. 跨机 Kafka 故障域、网络分区与磁盘故障演练。

### P1（能力补齐）

6. vLLM/7B 真实服务与并发/延迟；
7. NetApp 台账接入；
8. 真实中文 PII 语料与人工标注评测；
9. OpenZiti 持续隔离策略（身份禁用/路由策略）与重新认证防护；
10. 7×24 长稳与生产容量。

### P2（工程完善）

11. 演示环境 CI 化与截图回归；
12. 生产 HTTPS 回调与正式证书链；
13. 审计整库截断检测与 immudb 交易证明导出；
14. 审批放行到 PEP 执行的端到端编排。

---

## 10. 2026-11-24 增量：检测上下文与验收对账工具链

本轮针对“归属识别、定位/攻击标签接入、M4/M6/M8 评测、脱敏台账、处置回执、人工耗时、
连续运行对账、万台/十万/五秒实测”八项缺口，新增**可运行代码与可核对产物**，但不改变
“M1–M19 整体未验收”的结论。

### 10.1 检测上下文与攻击标签

- `Alert.context` 由图谱可观测事实解析：资产类型、房间/楼宇、安全区域、归属组织、
  定位方法与置信度、证据 ID；无法解析的字段进入 `unresolved`，不猜测填充。解析按告警
  `created_at` 过滤时序边，过期定位不会被当作当前事实。
- CDC 台账事件现写入 `OWNED_BY / LOCATED_AT / PART_OF`，RADIUS 身份事件在提供
  `person_id/org_id` 时写入 `AUTHENTICATED_BY / MEMBER_OF`；这些边是检测上下文和 M2
  推理的真实数据入口（无真实校园数据时仍需夹具）。
- 攻击链摘要与 Incident 新增 `locations/buildings/owner_orgs/affected_locations`，
  随告警进入事件、报告与北向接口。
- 攻击标签可从事件载荷（Suricata/Wazuh/剧本）或 `POST /api/v1/detection/labels` 导入，
  标签带 `label_source/label_confidence`；技术编号按基线映射补战术；非法编号进入
  `unresolved_labels`，不污染告警标签。
- 局限：仍无真实扫描器/传感器现场数据；标签映射为可运行基线，非完整 ATT&CK 图谱。

### 10.2 M4/M6/M8 端到端评测

- 数据集新增可选 `assets.jsonl / vulnerabilities.jsonl / vuln_truth.csv /
  risk_truth.csv / attack_scenarios.jsonl`；`aegis eval synth --endtoend` 生成合成夹具。
- M4 经 `RiskAssessmentPipeline.stage1_detect`，版本区间匹配已实现（已修补版本不命中）；
  M6 经 `stage3_grade`，`path_reachability` 修复 `inZone` 主机可达；
  M8 经 `AttackChainCorrelator`。
- 合成夹具基线：M4 **100%/100%**（24 对）；M6 精确 **25%** / 差一级 **100%**（24 对，
  暴露默认 Rctx 权重与专家表的校准差距）；M8 召回 **75%** / 精确 **50%**（4 剧本，
  碎片化链被如实漏检）。
- 新增验收守护：`--acceptance` 在数据集 `acceptance_eligible=false` 时拒绝通过门禁。
- 局限：合成夹具不是 300 CVE 靶场/校园真实标注；M4 的 Wazuh 全量库、M6 专家季度回归、
  M8 20 组真实剧本仍未完成。

### 10.3 响应侧：回执、人工耗时、连续对账

- **设备侧处置回执**：SQLite 持久化，字段含 `execution_mode`（stub/real/remote/mcp_tool/
  none/error）、`attempt`、`simulated`、`detail_digest`、链式哈希；同键同内容幂等，
  内容变化追加 attempt；旧库启动时自动迁移；审计记录锚定 `receipt_ids/chain_head`。
- **人工响应耗时**：审批库按 `human/auto/timeout_auto/denied` 分组输出 p50/p95/max；
  未裁定人工审批单列，不污染样本。
- **连续运行对账**：`aegis ops reconcile` 逐周期核对接口、巡检记账、报告产物哈希、
  回执动作集合、审计链与热副本；产物原子写 + `history.jsonl` + `SHA256SUMS`；
  `--inject-failure` 可证明对账能发现副本缺失。
- 局限：回执仍以 stub 为主；真实 PacketFence/Cilium/OpenZiti 生效、设备时钟同步与
  签名 ACK 未验收；连续对账为进程内 TestClient，不是生产 7×24。

### 10.4 万台/十万/五秒本机规模实验

- `aegis ops scale --devices 10000 --events 100000 --responses 100`：10,000 台巡检
  计划/分片/记账/覆盖率与唯一目标对账；100,000 条合成事件经真实采集管道与检测出口，
  核对 accepted+rejected=records、唯一事件 ID；stub PEP 响应测 t_detect→t_verify 分位。
- 本机实测（`var/acceptance/local-20261124/`，Windows 11/Python 3.11/D1 local/stub PEP）：
  10,000 台巡检计划/记账一致（succeeded 9,800 / failed 200，相对台账覆盖 100%，相对
  12,000 配置目标 83.33%）；100,000 条事件 accepted 100,000 / rejected 0 / 唯一 ID
  100,000，294 条/s，耗时 340s；100 次响应成功率 100%，p50 139ms / p95 168ms /
  p99 952ms / max 2,690ms（≤5s）。
- 所有产物 `synthetic=true`、`acceptance_eligible=false`，并列出不能外推的原因
  （真实网络、Kafka 集群、真实设备生效时延）。
- 局限：不能替代 M12/M16/M17 的现场验收；SQLite 证据库在 100k 时呈超线性（340s），
  真实峰值、故障注入、跨机长稳仍未执行。

### 10.5 M2 归属识别改进

- HAN 元路径评分升级为 v2：元路径可靠性 × 1/跳数 × 最小边置信度，多路径 noisy-OR 聚合，
  保留 `support`、归属/位置 margin、`ambiguous`，置信度经 `1-exp(-3*score)` 校准。
- 合成 400 台 test 集 M2 由 82.14% 提升至 **88.39%**（位置 100%；身份层 100% /
  仅业务层 86.17%）；错误集中于无 802.1X 覆盖且依赖同房间对端的设备。合成身份模型
  改为一设备一责任人，修复共享 Person 多组织冲突。
- 仍未达标：需真实 802.1X/RADIUS/LLDP/NetBox 数据与人工盲标；合成/M2 台账已标注
  `acceptance_eligible=false`。

详细命令、产物字段与边界见 [验收对账工具链](acceptance-harness.md) 与
[评测体系](evaluation.md)。

## 附录 A：常用命令

```bash
# 自检 / 配置 / 指标
python -m campus_aegis.cli doctor
python -m campus_aegis.cli config show
python -m campus_aegis.cli metrics list

# 服务
python -m campus_aegis.cli serve --host 127.0.0.1 --port 8080
python -m campus_aegis.worker
python -m campus_aegis.cli deploy check --mode d1_center_private_cloud

# 评测
python -m campus_aegis.cli eval pii --corpus datasets/pii-zh/eval_zh.jsonl --out var/eval/pii-zh.json
python -m campus_aegis.cli model contract-check --help

# 模拟场景
python -m campus_aegis.cli scenario generate --devices 400 --seed 42
python -m campus_aegis.cli scenario seed --devices 600 --seed 42
python -m campus_aegis.cli scenario incident --devices 200 --seed 42

# 演示环境（Windows PowerShell）
.\scripts\start-demo.ps1
.\scripts\start-demo.ps1 -Stop
.\scripts\start-demo.ps1 -Reset

# 测试
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\ruff.exe check src tests scripts
```

## 附录 B：关键环境变量（节选）

| 变量 | 用途 |
|---|---|
| `AEGIS__APP__RUNTIME_PROFILE` | `local` / `production` |
| `AEGIS__API__AUTH_MODE` | `token` / `disabled` |
| `AEGIS__API__OIDC_ISSUER` / `..._CLIENT_ID` / `..._CLIENT_SECRET` | Keycloak 接入 |
| `AEGIS__BUS__KAFKA_BOOTSTRAP_SERVERS` / `..._SECURITY_PROTOCOL` | Kafka |
| `AEGIS__BUS__NATS_SERVERS` / `..._TOKEN` / `..._TLS_ENABLED` | NATS |
| `AEGIS__STORAGE__BUSINESS_DATABASE_URL` | PostgreSQL（outbox/会话/任务） |
| `AEGIS__COMPLIANCE__AUDIT_BACKEND` | `memory` / `database` / `immudb` |
| `AEGIS__COMPLIANCE__IMMUDB_*` | immudb 客户端与凭据 |
| `AEGIS__COMPLIANCE__PRESIDIO_ENDPOINT` / `..._LANGUAGE` | 脱敏服务 |
| `AEGIS__VECTOR__EMBEDDING_ENDPOINT` / `..._MODEL` | BGE-M3 嵌入服务 |
| `AEGIS__LLM__CLOUD_API_KEY` | Spark（只经环境变量） |
| `AEGIS__OBSERVABILITY__METRICS_PERSIST_PATH` | 指标台账隔离（演示环境） |
| `AEGIS_TEST_*` | 门控集成测试端点 |

## 附录 C：证据目录

- `var/local-lab/`：Kafka、kind、NATS、容量、启动与故障演练；
- `var/local-lab/bootstrap/`：Wazuh、NetBox、Cilium、OpenZiti、immudb、ClickHouse、
  Keycloak、Milvus/BGE-M3、Presidio、Suricata、HomeMole 等；
- `var/eval/`：M1 基线、PII 评估、合成评测；
- `var/tmp/verify/`：全量回归日志；
- `var/models/`：L1 模型制品；
- `datasets/`：真实准备集、模拟场景、PII 语料；
- `var/demo/`：演示环境数据与凭据（本机）。

## 附录 D：术语

| 术语 | 含义 |
|---|---|
| PEP | Policy Enforcement Point，策略执行点 |
| PDP | Policy Decision Point，策略决策点 |
| outbox | 先落库、后投递的可靠消息模式 |
| M1–M19 | 任务书 19 项验收指标 |
| RF3 / minISR | Kafka 副本数与最小同步副本 |
| CDC | 变更数据捕获 |
| GraphRAG | 图增强检索生成 |
| SSO | 单点登录 |

---

> **再次声明**：本报告中的模拟数据、单机实验、回环测试与合成评测均不能替代校园真实数据、
> 真实设备与跨机环境的验收。M1–M19 整体保持未完成；对外引用任何数字前，请先阅读
> [B/C 验收包](bc-acceptance-pack.md)、[本机实验记录](local-bc-lab.md) 与
> [外部系统联调记录](backend-integrations.md) 中的适用范围。
