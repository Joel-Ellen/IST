# 实施路线（对齐设计方案 §8 里程碑）

2026-11-19 外部系统接入批次：①三类 PEP 真实客户端（PacketFence VLAN 重分配+回滚、Cilium CiliumNetworkPolicy 创建/更新/删除、OpenZiti 会话吊销+只读验证；real 模式缺配置构造期报错，失败返回 failed 回执）；②Wazuh 真实 API（Basic→JWT、401 刷新、代理/SCA/漏洞库、版本提示）并入风险管道（不可达降级不阻断）；③vLLM 与边缘 7B 的 OpenAI 兼容客户端（结构化输出、私有/气隙允许）；④中文 PII 合成评测语料（20 正+5 负）与 span 级精度评估（detect 与掩码共用识别逻辑，命令 `aegis eval pii`）。新增测试 19 项（PEP 5、Wazuh 4、vLLM/edge 5、PII 5）。真实设备/集群/模型仍未验收，见 [外部系统接入](backend-integrations.md)。

2026-11-19 跨来源核对与交付包：①HomeMole（2 设备/12 窗口/59 特征）与已训练模型契约核对——54 维严格超集、全部有限、无主动探测；冻结模型跨来源预测：手机 6/6 正确、**摄像头 6/6 高置信误判为手机**；根因为同名特征方向语义不一致（`up_down_byte_ratio` 反转、flow_duration 类间差异消失），结论为跨来源直接推理不可用；新增 `aegis model contract-check` 自动门控（缺失特征/非有限值/类间方向反转 → ok=false，实跑命中 4 项反转，见 [HomeMole 核对](cross-source-homemole.md)）。②新增 `aegis release build|verify`（离线 wheel+前端+配置/部署/文档、RELEASE.json、SHA256SUMS、zip 校验）与 [运维手册](operations-manual.md)（安装/升级/回滚/备份/排障/安全清单）。全量测试与新用例通过、ruff 0。

2026-11-18 后端补全批次：①L2 行为模型可训练化（序列特征 IsolationForest 基线 + 设备异常模型融合）与 APT 狩猎（DNS/ICMP/HTTPS 隧道检测、内存取证 beacon/tunnel/ja4/off_hours 查询、置信度=最强证据+佐证）；②MulVAL 本地攻击图推理（hacl/inZone/vulExists → 多跳路径 + what-if）与无害验证三模块（只读原语、破坏性载荷拦截、WAF 页≠漏洞存在、执行器必填）；③SQLite 持久化检查点（崩溃续跑、不可变冲突）与磁盘环形缓冲（分段 fsync、跨进程游标、环形覆盖计数、坏行跳过）；④本地 RAG（特征哈希向量 + BM25 RRF 融合 + Louvain 社区摘要）；⑤Casbin PDP（与内存 PDP 12 组决策逐条一致、默认拒绝、热加载）。全量 774 passed、ruff 0。外部系统（Suricata/KAIROS、真实漏洞库/MulVAL、BGE-M3/Milvus、Redis/Kafka、Kafka 三副本）仍未接入，见 [后端补全](backend-completion.md)。

2026-11-18 校园攻击剧本演练：新增 `aegis scenario incident`——6 阶段 ATT&CK 模拟告警链（弱口令→脚本→持久化→C2→横向→外传）按共享战役证据聚为攻击链并触发 APT 判定；对教务服务器做被动 CVE（模拟 CVE/EPSS/KEV）→ 无害验证状态机 → R_ctx 定级；摄像头 L2 机器双签自动隔离、服务器 L3 双人审批待办；审计一致并生成事件调查报告（模板修正：引用校验三态、审计归档字段）。全量 742 passed、ruff 0。**模拟数据，不构成 M4–M8/M11/M12 验收**。见 [校园模拟场景](campus-simulation.md)。

2026-11-18 校园模拟场景：新增 `aegis scenario generate|campus`——按真实校园结构（11 栋楼宇/区域、楼宇-楼层-房间、7 个网络分区与 VLAN、交换机端口命名、教职工工号/学生学号、影子设备与 NAT、变更工单）生成模拟数据集（设备级物理组隔离、确定性 seed），并提供端到端演练（建图 → 校园 train 上训练 L1 → 识别 → 影子发现 → 信任/审批 → 快路径处置 → 审计/报告，独立存储目录）与 `scenario seed`（灌入工作台主库：资产/识别历史/待批审批/审计/报告）。实测 160 设备演练全链路贯通（识别 10/10、影子 12 候选、Tscore 27 触发处置、审计一致、报告成功）。**全部为模拟数据，不构成现场验收**。全量 741 passed、ruff 0。见 [校园模拟场景](campus-simulation.md)。

2026-11-18 采集吞吐优化：证据登记与 outbox 投递批量化（`EvidenceStore.register_many` 单事务原子批、`deliver_many` 一次领租/回写、失败保留指数退避；管道预处理一次共享、批量失败回退逐条且不重复稽核；`ingestion.batch_evidence` 开关）。实测单机 SQLite 采集吞吐 **14.8 → 2,171 条/s（约 147×）**，语义与回归测试保持（新增 6 项批量语义测试）。全量 737 passed、ruff 0。见 [容量基线](capacity-baseline.md)。

2026-11-18 单机容量基线：新增 `aegis bench`（图写入/子图查询/真实 HTTP API/作业队列/采集管道，可 `--graph-backend` 对照、`--scale` 调规模、`--out` 落 JSON；作业基准用独立临时库不触碰生产队列；bootstrap 日志重设导致 CLI JSON 污染已修复）。实测（32 逻辑 CPU Windows 本机，local 档）：memory 图写 215,755 ops/s；memory 2 跳子图 p95 0.034ms；API 子图 p95 2.78ms；SQLite 图 113 ops/s；作业队列 12.8 jobs/s（往返 p95 33.3ms）；**采集管道 18.3 条/s**——瓶颈定位为逐事件持久化证据+outbox 事务，属已知容量缺口（生产需 PostgreSQL+批量/异步投递）。全量 731 passed、ruff 0。见 [容量基线](capacity-baseline.md)。

2026-11-18 部署与验收包（备份/就绪检查）：新增 `aegis backup create|verify|restore`——SQLite 在线一致性快照（8 个库）+ 图谱（sqlite 复制/生产后端快照导出）+ 模型产物 + 配置，清单逐文件 SHA-256、原子生成、恢复先全量校验且默认拒绝覆盖、路径映射防穿越；新增 `aegis deploy check --mode --probe`——逐模式检查配置/资产/存储可写/生产护栏，外部依赖标记 unverified（local 档显式提示覆盖了生产后端）。实测：真实项目备份 34 文件校验通过、冲突拒绝与 --force 恢复往返成功；production D1 检查 17 ok/0 failed/5 unverified（模型、Kafka、NATS、Nebula、vLLM）。全量 727 passed、ruff 0。见 [备份与部署检查](backup-and-deploy-check.md)。

2026-11-18 报告 GraphRAG 真实模型：报告引擎动态段落接入真实 LLM 并强制引用核验——引用未通过的段落**不得进入报告**（降级统计模板），空段落同样降级；提示词按小参数模型实测重构（4B 模型只能稳定处理单条证据，多条时取首条并文档化限制）；云端 provider 兼容 Markdown 代码围栏输出。真实模型 A/B 验证：有证据→段落采用且 verified=True；无证据→无出处断言被拒、degraded=True。全量 716 passed、ruff 0。

2026-11-18 真实情报源接入（NVD）：s12 新增 NVD CVE 2.0 连接器——有界 120 天增量窗口（`lastModStartDate/EndDate`）、`resultsPerPage` 上限 2000、CVSS 多版本优先取值、游标为批内最大 `lastModified`（naive 时间按 UTC 解析）。**真实外网验证通过**：连续两轮各拉 5 条真实 CVE，游标从 2026-10-15 推进到 2026-11-11；`AEGIS_TEST_NVD=1` 门控集成测试通过（2.6s）。支持 `api_key + api_key_header` 头部认证（NVD 配额提升）。

2026-11-18 真实情报源接入（EPSS/NVD）：修复 EPSS 连接器日期参数（`date=latest` 无效应省略）并让游标记录实际数据日期（opaque，同日重拉幂等）。**真实外网验证通过**：FIRST EPSS API（407,165 条 CVE）拉取 100 条真实记录、游标推进到 2026-11-17，第二轮同日重拉 100 条且游标不推进；经完整采集管道（脱敏→ECS→质量稽核→总线）50 条记录 0 拒绝。新增 `AEGIS_TEST_EPSS` 门控的真实集成测试。全量 714 passed、33 skipped、ruff 0。

2026-11-18 真实智能体编排：智能体自评可选接入真实 LLM（`agents.llm_assist`，默认关闭保持确定性）——提示含脱敏工具结果，要求 `{assessment, risk_level, citations}`；引用由网关逐条核验，核验失败自动转人工（needs_human）；LLM 不可用降级为规则自评不阻断任务；输出仅为建议/草稿不触发处置。真实模型端到端验证：Spark 生成无出处断言 → 核验失败 → 转人工并写审计（符合 §5.7.2 设计）。全量 714 passed、ruff 0。

2026-11-18 证据引用核验：新增 `llm/safety/citation.py` CitationVerifier——证据引用须真实存在、摘要完好（篡改上抛 ConflictError 不降级）、摘录须与脱敏内容一致；规则引用须存在于指纹库；外部日志/片段只做结构校验并显式标注 structural；核验报告写审计。网关 `_verify_citations` 由"仅查字段"替换为逐条核验。真实模型端到端验证通过（Spark 输出引用真实证据 ID + 匹配摘录 → verified=True + 审计落盘）。新增 `EvidenceStore.verify_citation`（同访问门控 + 审计，不返回原文）。全量 710 passed、ruff 0。

2026-11-18 权限可见性：新增 `GET /auth/permissions`——菜单可见性由**同一 PDP 策略**按角色计算（不重复硬编码矩阵），前端菜单过滤 + 路由守卫（越权页面提示，后端仍 403 强制）；修复中间件把 `/audit/verify` 误映射为 execute（只读校验应为 read），补 auditor 精确路径读策略、sentinel tasks 列表规则与审批签核写策略。全量 701 passed、ruff 0。

2026-11-18 标注审核导出：`IdentificationService.export_confirmations()` 导出跨设备人工标注审核记录（模型预测 vs 人工确认/更正/撤销、复核人、证据、修订次数），`GET /assets/identifications/export`（json/csv，需认证 + auditor 读策略；匿名拒绝），前端资产页加导出入口。全量 696 passed、ruff 0。

2026-11-18 运维闭环续：报告生成接入持久化后台作业（`report.generate` + worker 执行 + async_mode 提交返回 job_id + 幂等）；前端新增审计页 AuditView（记录表 + 完整性校验 + SSE 实时流 + Merkle 根）与图谱交互 GraphView（/graph/query 子图模式新增 include_graph 返回节点/边结构，前端 SVG 渲染 + 节点属性查看）。全量 693 passed、ruff 0。

2026-11-18 持久化审批：ApprovalMatrix 从内存字典改为持久化审批存储（SQLite，var/zerotrust/approvals.sqlite3，跨重启可追溯），新增 ApprovalStore、人工签核/值班确认语义（L3 双人签核满 2 人放行、同人不重复计签、驳回即终态、模式互斥）、审批 API（GET /approvals、POST sign/confirm）与前端审批队列（待批列表 + 签核/驳回/值班确认）。全量 689 passed、ruff 0。后续：审计页面、报告任务、指标大屏、图谱交互。

2026-11-18 L1 基线训练：在真实 UNSW 数据（3 类、17 物理设备设备级隔离、14869 窗口、54 维特征）上完成 LightGBM 训练与 M1 评测。正式准确率结论：L1 基线 38.5%（balanced 40.03%）、macro-F1 0.53，远低于 M1 ≥95%，不达标；多数类基线 94.4% 原始准确率是类不均衡假象（macro-F1 0.32）。根因：security_camera 与 office_mobile_terminal 在 54 维特征空间重叠（1786/3088 误判），且标签为「函数映射类」非物理身份，需确认真实标注与特征工程。见 [L1 基线报告](training-l1-baseline.md)。

2026-11-17 云端模型增量：CloudProvider 从占位替换为真实讯飞星火 MaaS v2 客户端（端点 https://maas-api.cn-huabei-1.xf-yun.com/v2、Bearer 鉴权、max_completion_tokens/无 temperature/thinking 控制/schema 注入 prompt+严格 JSON 解析、5xx/429 重试与 4xx 不重试、D4 气隙拒绝、不信任环境代理、本地 health + 最小补全探测）。**真实模型验收通过**：verify_connection 516ms、结构化调用返回 {\"answer\": \"2\"}、网关全链路（脱敏→注入检查→真实模型）通过；线级桩 10 项。旧端点 spark-api-open 不稳定已弃用。见 [云端模型](llm-cloud-provider.md)。

2026-11-17 采集连接增量：南向真实采集连接层已实现——持久化增量游标（timestamp/sequence/opaque，单调推进+重叠窗口+显式重放）、PollingRunner 的 at-least-once 编排（拉取→解析→发布→成功后推进游标）、真实 HTTP 采集基类（httpx 客户端、指数退避重试、限流、Bearer/Basic 认证、TLS 校验、next 分页、默认不信任环境/系统代理）、真实 UDP/TCP syslog 接收器（RFC5424/3164，回环实测），以及 s12 台账/情报的四个真实 HTTP 连接器（NetBox/ITSM/FIRST EPSS/TAXII 2.1，线级桩验证）。全量 670 passed、31 skipped、ruff 0。真实 NetBox/SNMP/RADIUS/DHCP 等外部系统未接入，桩测试不冒充现场验收，见 [采集连接](ingestion-connectivity.md)。

2026-11-17 图谱生产驱动增量：NebulaGraph 主存储与 Neo4j 可选后端已实现，包括属性 JSON 序列化、edge_id 先查复用/最大 rank+1/递增重试的边 rank 分配、三后端统一规范合并语义（Neo4j 单条 Cypher 原子合并）、逐条单语句批量写、Neo4j `edge_id` 唯一约束与 `UNWIND` 批量写、只读查询词法清洗（引号/反引号/注释转义 + 单语句/起始白名单/写关键字黑名单/`LIMIT-SKIP` 拒绝 + 后端硬上限）、Nebula 客户端有界超时（池归属正确）、`iter_*` 统一按批 keyset 分页、流式快照导出与 append-only `SHA256SUMS`（清单文件锁）、时间规范化 `content_hash`、恢复幂等、CDC 后端无关接线、生产图后端护栏、bootstrap 失败回滚与语法错误 4xx 映射。三轮对抗评审共 62 项发现全部修复并经逐项复核（第三轮验证 agent 因 API 余额不足失败，由主流程亲自核验：绕过向量、rank、合并语义、bootstrap 回滚与 4xx 映射均实测通过）。全量 632 passed、31 skipped、0 failed，ruff 0。Nebula 97 项与 Neo4j 56 项契约/翻译测试均基于注入替身，不等于真实集群验收；本机无 Docker/WSL Linux，dist.neo4j.org 返回 403，真实集群、5000 TPS、3 跳 ≤300ms、故障演练仍未验证，见 [图谱生产驱动](graph-production.md)。

2026-11-17 NATS 指令增量：Core NATS 低延迟指令通道已实现，包括 `aegis.cmd.*` 命名空间约束、flush 发布确认、请求/应答 ack 信封（端到端截止时间、ack 优先于预算判定）、断连快速失败、untrusted 入站、并发安全生命周期（start 全程持锁/订阅失败整体回滚）与重连就绪、快路径远端 PEP 下发/回滚及预检工具；两轮对抗评审发现的 31 项问题（发布误报成功、超时误分类、并发竞态、回调线程标记错位、执行器收尾互锁、生产认证缺口等）已全部修复并经逐项复核。全量 425 passed、ruff 0 违规；隔离真实 nats-server v2.11.3（SHA-256 校验）上集成 6 项、预检与断连/重连演练 6 项（含回调内 stop 快速关停）全部通过。生产 TLS/认证集群与容量验收待完成，见 [NATS 指令通道](nats-command-bus.md)。

2026-11-17 Kafka 增量：实际确认发布/手动 offset 提交、持久化消费租约和回执、CDC 失败重放及旧 IP 防回退、实时 /ready 503、独立主题运维工具已实现。全量 347 passed，隔离 PostgreSQL 13 passed，隔离真实 Kafka 3 passed。Flink、生产集群与容量仍待推进（NATS 指令通道见上条），见 [Kafka 总线及验证](kafka-event-bus.md)。

2026-11-17 生产脱敏与投递增量：实际 Presidio Analyzer 客户端、必需能力校验、HMAC 稳定假名、失败拒绝原文下传，以及证据/outbox 原子保存、租约回收、重试与死信操作已实现。最终全量 335 passed，隔离 PostgreSQL 12 passed。真实 Presidio、Kafka/NATS 与端到端生产对账仍未验收，详见 [脱敏与 outbox](masking-and-outbox.md)。

完整目标与验收缺口统一见 [项目完成矩阵](project-completion-matrix.md)。历史批次中的“待办”仅表示当时状态，不能据此推断最新模块状态，也不能用局部测试代表整个平台验收。

2026-11-17 证据增量：持久化脱敏证据、摘要与索引一致性检查、权限/用途限定读取、采集事件关联、证据页真实登记/查询和资产引用跳转已实现。全量 312 passed，隔离 PostgreSQL 11 passed。生产脱敏、持久化投递、来源认证与完整图谱展示仍未完成，见 [证据登记说明](evidence-registry.md)。

2026-11-17 增量：已补齐人工确认更正、撤销与重新确认，采用追加修订、前驱版本校验、完整操作历史和故障恢复；SQLite → PostgreSQL 迁移保留并验证修订链。全量测试 303 passed，隔离 PostgreSQL 10 passed，前端构建与浏览器生命周期验证通过。边界和后续证据核验工作见 [人工确认说明](identification-human-confirmation.md)。

代码框架已就位，后续按三阶段填充实现。每项标注主责模块与验收指标。

## P0 评测地基（已完成，2026-10-16）

- [x] `eval/dataset.py` + `datasets/`：数据集契约（manifest / samples.jsonl / ground_truth / 台账 / 扫描 / 工单 / NAT 信号）
- [x] `eval/synthetic.py`：合成数据集生成器（10 类 / 400 台 / 20 台预埋影子 / 36 间房，seed 可复现）
- [x] `eval/loaders.py`：通用流记录（Zeek/EVE/NetFlow/nDPI 列名别名）+ UNSW IoT 适配器 → 标准数据集
- [x] `eval/metrics.py`：混淆矩阵、多分类 P/R/F1、二分类、影子召回/误报（FPR + FDR 双口径）、归属 Top-1/Top-3
- [x] `eval/predictors.py`：oracle（上界校验）/ majority（下界）/ rule（L0）/ fusion（完整链路）/ trained（已实现并支持持久化加载）
- [x] `eval/runner.py`：M1/M2/M3 评测编排 + `seed_graph`（仅播种可观测事实，不泄漏待预测结论）
- [x] `eval/gate.py` + `eval/report.py`：阈值门禁（任务书 / `--strict` 设计目标）+ JSON/Markdown 报告
- [x] CLI：`aegis eval synth|datasets|run|gate`；`scripts/eval_baseline.py` 复现基线
- [x] 基线：M1 fusion 9.82%（L0 命中 11/112）、M2 82.14%（位置 100%）、M3 召回 100% / 误报 1.32% ✅
  （M2 v2 评分与身份模型修复后更新为 88.39%，见 [技术报告](technical-report.md) §10.5）

## P1 资产可见（M1–M6）

**1c 识别基线与运行时接线（2026-11-06 更新）**：
- [x] `pyproject [ml]` extra 安装：scikit-learn / lightgbm / pandas / pyarrow（已声明）
- [x] 特征矩阵：TrainedFusionPredictor 复用四模态抽取器，冻结训练集特征顺序与类别映射
- [x] `aegis model train` + `fingerprint/model_artifact.py`：LightGBM/RF 训练、版本目录、来源/指纹摘要、加载与完整性验证
- [x] 冻结模型参与 eval 和运行时 fusion；ingest 输出资产识别结果；L0 优先、低置信转人工。用法见 [L1 模型运行指南](l1-model-runtime.md)
- [ ] 指纹库扩充：由 L1 高置信样本 + 聚类生成候选规则，走 `propose_learned_rule` 双人复核（§5.1.4）

- [ ] `platform/bus.py`：接入 Kafka（24 分区、三副本 acks=all）与 NATS 低延迟指令通道 — M16
- [ ] `ingestion/adapters/s01..s12`：逐类对接真实数据源（Zeek/Mercury、SNMP/LLDP、WLC、DHCP/DNS、RADIUS、Wazuh、Suricata EVE、ONVIF/GB28181、门禁 CDC、Modbus/BACnet、Naabu/Httpx/Nuclei JSON、NetBox/OpenCTI）— M14
- [ ] `ingestion/governance/masking.py`：接 Presidio + AES-FF1 FPE / 一致性哈希假名化 — M19
- [ ] `mapping/engines/*`：ZMap → Masscan/Naabu/Nmap → fingerprintx/nerva/ObserverWard 三级流水线 + 分片调度 — M17
- [ ] `mapping/profiles.py`：L0–L3 策略档、教学时段自动降档、敏感网段纯被动 — 风险控制
- [ ] `fingerprint/modalities.py` + `fusion.py`：四模态特征工程与门控多模态注意力融合训练 — M1
- [ ] `fingerprint/shadow.py`：五路差分（含私接 NAT 检测、FlowPrint 半监督簇过滤）— M3
- [ ] `graph/backends/nebula.py`：NebulaGraph 主存储 + CDC 秒级更新 + 每日快照 — M2/M17
- [ ] `profiling/*`：五维画像 + HAN 三元路径归属推理 — M2
- [ ] `compliance/audit/*`：Ring-Buffer + immudb Merkle 证明 + ClickHouse 双写对账 — M19
- [ ] `frontend/`：工作台 V1（任务 / 证据 / 审批三视图）

**阶段门禁**：M1/M2/M3/M17/M19 达设计目标，D1 模式上线。

## P2 风险与检测闭环（M7–M12）

- [ ] `risk/passive_cve.py`：Wazuh SCA + Trivy SBOM 零扰动被动 CVE 匹配 — M4
- [ ] `risk/targeted_nuclei.py`：指纹定向模板抽取 + Docker 沙箱执行（禁破坏性 Payload）— M4
- [ ] `risk/harmless_verify.py`：PentestGPT 无害验证状态机（数学回显 / DNSLog 带外 / 静态资源差值）— M5
- [ ] `risk/mulval.py`：Datalog 事实生成 + 攻击图 PathReachability + Rctx 五级定级 — M6
- [ ] `detection/l1_signature.py`：Suricata/Sigma/Wazuh/IOC 碰撞 — M7
- [ ] `detection/l2_behavior/*`：Bi-GRU 加密流量异常、AE/IsolationForest 设备偏离、UEBA 账号基线 — M7
- [ ] `detection/l3_provenance/*`：UNICORN WL 子图草图、KAIROS TGN 时序边重构、HOLMES HSG、CAPTAIN 自适应规则 — M7/M8
- [ ] `detection/attack_chain.py`：ATT&CK 映射 + ≥3 战术阶段 + Θapt 判定 + 战役聚类 — M8
- [ ] `detection/apt_hunting.py`：30 天长窗、beacon/隧道检测、假设驱动狩猎 SOP — M9
- [ ] `compliance/reports/*`：Jinja2 + GraphRAG 填充 + Chromium/Markdown 双渲染与降级 — M18

**阶段门禁**：M4–M9/M18 达设计目标，盲测通过。

## P3 智能体与零信任（M13–M18）

- [ ] `agents/orchestration/*`：LangGraph StateGraph + Redis/Kafka Checkpointer + 优先级队列 — M10
- [ ] `agents/mcp/*`：全能力 MCP Tool Server 化（schema/权限标签/风险等级/速率配额/沙箱）— M10
- [ ] `agents/roles/*`：6 角色 ReAct + SOP 实现，辩论与 critic 仲裁 — M10/M14
- [ ] `llm/*`：vLLM 私有化 + 7B 边缘 + 云端备用；模型网关护栏；Hybrid Cyber-GraphRAG 双通道 — M13
- [ ] `llm/explain/*`：四段式卡片 + 六元组 + isotonic 置信度校准 + Citation Verification — M13
- [ ] `zerotrust/*`：Casbin PDP、Tscore 流式更新、三 PEP 并行、快路径预编译剧本（P50 1.85s / P99 3.77s）— M11/M12
- [ ] `zerotrust/approval.py` + `verification.py`：分级审批矩阵、处置验证、失败回滚重试、人工升级 — M11
- [ ] `deploy/`：D2 边缘 K3s（4C8G，72h 自治）、D3 混合云、D4 气隙一体机 — M14
- [ ] `observability/*`：19 项指标实时看板 + 月度验收报告 + CI 离线评测门禁 — 全指标
- [ ] 对照实验：与 3 人资深团队平行作业，MTTD/MTTR 对照 — M13

**阶段门禁**：M10–M16 达设计目标，M13 对照 ≥80%，全指标第三方复测。

## 2026-11-13 服务端识别链路

- [x] 实际 Observation 输入识别、资产识别字段回写、SQLite 识别历史及跨容器查询；接口与配置见 [识别 API](identification-api.md)。
- [x] 未配置训练模型时跳过占位 L1 分数，不把启发式占位结果冒充已训练识别。
- [ ] 外部数据源持续采集、持久化图谱与统一审计基础设施仍需按上文路线接入。


## 2026-11-13 后端基础闭环

- [x] API Bearer 凭据认证与 PDP 默认拒绝执行，生产禁止关闭认证。
- [x] 小规模 SQLite 图后端：节点/关系/时序边持久化与跨实例事务合并。
- [x] CLI/API 统一识别服务，按设备关联真实事件证据。
- [x] HTTP 幂等键、持久化待同步状态、失败重试与补偿接口，旧请求防回滚。
- 运行配置、边界与后续缺口见 [后端闭环说明](backend-closure.md)。不替代外部身份源、大规模图存储或自动补偿 worker。


## 生产化路线执行：阶段 1 第一批（2026-11-17）

- [x] SQLite 图/识别历史/任务队列的版本迁移与校验，旧数据保留。
- [x] 实际后台任务 API、租约领取与心跳、崩溃恢复、有限重试、排队取消、结果持久化。
- [x] 独立 worker 执行资产识别与定时补偿；Docker worker 入口更新。
- [ ] 多机生产数据库、其他业务域迁移、用户会话/登录、执行期限与监控仍待后续批次。
- 接口、运行方式与边界见 [阶段 1 交付记录](production-stage1-jobs.md)。


## 生产化阶段 1 第二批

- [x] PostgreSQL 任务队列驱动、凭据脱敏、迁移/并发/租约真实数据库联调。
- [x] 必须执行集成测试时，缺少测试连接配置直接失败。
- [ ] 其他业务数据存储、跨机运行与前端登录接线仍在后续范围。
- 详情见 [PostgreSQL 任务存储](postgres-task-storage.md)。


## 生产化阶段 1：业务库扩展

- [x] 识别历史、幂等记录、待同步状态接入 PostgreSQL 统一业务库。
- [x] 任务队列可沿用统一业务库，支持单独 URL 覆盖。
- [x] 旧 SQLite 识别历史只读导入、重复执行保护和冲突回滚。
- [ ] 资产图、审批、统一审计与用户会话仍需后续实现。


## 生产化：审计持久化与清理

- [x] PostgreSQL/SQLite 审计链、头锚、载荷摘要、分类查询、完整性与证明。
- [x] 删除不可达占位识别路径、未使用评测注册表、训练占位豁免和 immudb 静默回退。
- [ ] 外部 WORM 锚定、数据库权限隔离、链容量验收及前端登录仍待推进。
- 详情见 [审计持久化与旧路径清理](audit-persistence-cleanup.md)。


## 浏览器登录与任务工作台

- [x] 本地用户开通、scrypt 密码、持久化可撤销会话、CSRF、账号失败锁定。
- [x] React 登录/退出、刷新恢复、真实后台任务查询和识别提交表单。
- [x] Sites 插件本地依赖工作流、生产构建、Playwright 实际浏览器验证。
- [ ] 外部身份源、其他业务页面、公共资源块优化和部署验收仍待推进。
- 用法与边界见 [浏览器工作台说明](browser-login-jobs.md)。


## 浏览器资产管理闭环

- [x] 资产搜索/筛选/服务端分页，资产详情、IP 与识别证据历史。
- [x] 纳管输入校验，重复身份键纳管保留未指定属性。
- [x] 资产详情提交观测 → worker 处理 → 历史回看，实际浏览器验证。
- [ ] 人工确认、审批工作台、审计页面、生产查询容量仍待推进。
- 使用与边界见 [资产管理工作台](asset-management-workbench.md)。


## 真实训练数据准备（2026-11-17）

- [x] 核验公开来源与数据任务，下载 UNSW 2016 官方 20 天真实 CSV ZIP 及设备清单。
- [x] 物理设备隔离的 3 类数据：14,869 窗口、17 物理组，54 维真实观测特征矩阵。
- [x] 下载校验、转换、特征导出、训练前校验和 balanced 训练入口。未启动完整训练。
- [ ] 七类校园资产、独立盲测和真实 M2/M3 真值仍缺，不能宣称十类验收数据齐备。
- 详细来源/许可状态/命令见 [真实数据训练准备](real-data-training-plan.md)。
# 2026-11-17 人工确认增量

已完成资产识别人工确认 API、独立持久化标注、身份与幂等校验、并发／过期保护、图谱失败恢复、SQLite → PostgreSQL 确认迁移，以及资产详情页确认和历史展示。后续批次已补追加式更正／撤销；模型预测保持原样。验证与边界见 [人工确认说明](identification-human-confirmation.md)。证据登记已接通，外部引用仍不自动视作训练或评估真值。

