# 后端补全批次（检测 / 风险 / 耐久性 / RAG / PDP）

本批把 5 组占位模块替换为可运行的本地实现，全部有回归测试。**外部系统仍未接入**，
每项都注明可替换后端与未验证边界。

## 1. L2 行为模型与 APT 狩猎（§5.5.1 / §5.5.3）

| 模块 | 实现 | 说明 |
|---|---|---|
| `BiGruTrafficModel` | 序列特征（长度/统计/差分/自相关/频谱峰）+ `IsolationForest` 可训练基线 | **不是** Bi-GRU：深度模型需 torch/GPU（未安装）；接口不变，可替换 |
| `DeviceAutoEncoder` | EWMA 基线 + `IsolationForest` 设备异常模型（`fit_isolation_forest` / `score_anomaly`） | 行为层取两者较大值并附解释 |
| `TunnelDetector` | DNS（长子域/高熵/唯一率/TXT 占比）、ICMP（大包/定长/高熵）、HTTPS 小包高频 | 启发式阈值，需现场数据校准误报 |
| `SlowAttackHunter` | 内存取证存储 + `beacon / tunnel / ja4 / off_hours` 查询；置信度 = 最强证据 + 佐证加成 | ClickHouse/ES/图执行器未接入，遇到时明确报 `NotImplementedCapabilityError` |

`aegis scenario incident` 已联动 L2 与狩猎路径（模拟数据）。

## 2. 风险（§5.4.2 / §5.4.3）

- **MulVAL 本地图推理**：由 `hacl / inZone / vulExists / vulProperty` 事实构建攻击图，
  BFS 生成多跳路径并按 CVSS 成功率计算可达性；`what_if` 支持阻断边对比。
  **外部 MulVAL/XSB 推理机未接入**（接口保留）。
- **无害验证三模块**：Reasoning 选择只读原语 → Generation 生成 GET/DNS 请求并**拦截破坏性载荷**
  （`rm -rf` 等）→ Parsing 按原语判定（**WAF/登录拦截页 ≠ 漏洞存在**）。
  执行器必须注入，未提供时明确报配置错误，不伪造网络结果。验证结论入审计链。

## 3. 崩溃续跑与零丢包（§6.2 / §5.9）

- `SqliteCheckpointer`：不可变检查点（同 ID 不同内容 → ConflictError）、`latest/history`、
  `resumable_tasks()` 崩溃扫描入口；进程重启后数据仍可恢复。
- `DiskRingBuffer`：分段 JSONL 追加 + fsync（`sync_each_write`）、跨进程游标
  （`cursor.json`）、消费后删段、超容量环形覆盖并计入 `dropped`；损坏行跳过不中断。
  单机本地磁盘缓冲；跨机高可用仍依赖 Kafka 三副本。

## 4. 本地 RAG（§5.7.1）

- `GlobalVectorRetriever.vector_search`：确定性**特征哈希嵌入**（词袋分桶 + L2 归一化）
  的余弦检索——不是 BGE-M3 语义嵌入；BGE-M3/Milvus 未接入，可替换。
- `retrieve()`：BM25 + 向量 **RRF 融合**，返回 `embedding_backend=hash_baseline`。
- `graph_communities/community_summary`：基于图存储的 **Louvain 社区检测**与结构化统计
  （规模/关键节点/关系分布），按查询词面相关性排序；LLM 社区报告未生成（标注）。

## 5. Casbin PDP（§5.8.1）

`CasbinPdp` 真实加载 `config/policies/casbin_model.conf` 与 `casbin_policy.csv`；
对 12 组典型决策与 `MemoryPdp` 逐条比对一致（默认拒绝、通配符、动作正则）；
支持义务（审批/用途标签）、`policies()` 列举与 `reload()` 热加载；
模型/策略文件缺失或语法错误在构造期抛 `ConfigurationError`。

## 验收状态

- 全量 **774 passed / 34 skipped / 0 failed**，ruff 0 违规；新增 32 项测试
  （检测 7、风险 7、耐久性 7、RAG 6、Casbin 5）。
- **仍未验证**：真实 Suricata/KAIROS/HOLMES 集成、真实漏洞库与 MulVAL 推理机、
  BGE-M3/Milvus、Redis/Kafka Checkpointer、Kafka 三副本零丢包、真实流量下的误报率。
  这些均需现场系统与数据，不能用本地基线冒充验收。
