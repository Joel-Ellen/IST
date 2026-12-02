# 模块地图（设计方案 → 代码）

| 设计章节 | 主题 | 代码模块 | 关键类 / 入口 | 状态 |
|---|---|---|---|---|
| §1.3 / §7.2 | 19 项指标台账与阈值 | `observability/metrics_registry.py`、`core/constants.py` | `METRICS`、`MetricId` | 骨架完成 |
| §4.4 | 12 类数据源适配器 | `ingestion/adapters/s01..s12` | `SourceAdapter` 子类 + `ADAPTERS` 注册表 | 注册完成，采集逻辑占位 |
| §4.2 L2 | 事件总线 / 低延迟指令入口 | `platform/bus.py`、`platform/kafka_bus.py`、`platform/nats_bus.py`、`platform/nats_admin.py` | `EventBus`、`InMemoryEventBus`、`KafkaEventBus`、`NatsCommandBus`、`NatsSessionImpl` | 内存事件总线、Kafka 事件驱动与 Core NATS 指令通道已实现，隔离真实 nats-server 联调通过；NATS 真实集群/TLS/认证集群/容量未验收 |
| §5.9 / §6.4 | PII 脱敏、ECS 标准化、质量稽核 | `ingestion/governance/{masking,normalize,quality}.py` | `MaskingGateway`、`EcsNormalizer`、`QualityAuditor` | 占位 |
| §5.1.1 | 四模态特征（xstat/xfreq/xprobe/Gcorr） | `fingerprint/modalities.py` | `XStatExtractor`、`XFreqExtractor`、`XProbeExtractor`、`GcorrExtractor` | 接口+占位 |
| §5.1.2 | 分层融合决策（L0 规则 / L1 门控注意力 / L2 零样本 / L3 人在环） | `fingerprint/fusion.py` | `LayeredFusion`、`RuleDirectJudge`、`GatedMultimodalFusion`、`ZeroShotFallback` | L0 + 保存的 LightGBM/RF L1 + L3 可用；深度编码器待实现 |
| §5.1.3 | 影子资产五路差分 | `fingerprint/shadow.py` | `FiveWayDiffEngine`（台账/扫描/私接NAT/rogue/FlowPrint 簇） | 接口+占位 |
| §5.1.4 | 指纹库治理 | `fingerprint/library.py` | `FingerprintLibrary` | 占位 |
| §5.2.1 | 测绘调度与策略档 L0–L3 | `mapping/scheduler.py`、`mapping/profiles.py` | `MappingScheduler`、`ScanProfile` | 接口+占位 |
| §5.2.1 | 探测引擎封装 | `mapping/engines/*` | `ZMapEngine`、`MasscanEngine`、`NaabuEngine`、`NmapEngine`、`FingerprintXEngine`、`NervaEngine`、`ObserverWardEngine` | 占位 |
| §5.2.2 | Device_UUID 复合锚定 | `core/ids.py`、`graph/anchoring.py` | `build_device_uuid()`、`EntityAnchor` | 算法骨架完成 |
| §5.2.3 / 附录 A | 图谱 Schema（19 实体 / 26 关系）、生产存储、只读查询、快照、CDC | `graph/schema.py`、`graph/store.py`、`graph/backends/{nebula,neo4j}.py`、`graph/snapshot_tool.py`、`graph/cdc.py` | `NodeLabel`、`RelationType`、`GraphStore`、`NebulaGraphStore`、`Neo4jGraphStore`、`CdcGraphWriter`、`snapshot_tool` | Nebula/Neo4j 驱动、批量 upsert、只读防护、快照与 production 护栏已实现（契约/翻译测试通过）；真实集群、5000 TPS、3 跳 ≤300ms、CDC 秒级未验收 |
| §5.3 | 五维画像 + HAN 三元路径归属推理 | `profiling/five_dimensions.py`、`profiling/han_metapaths.py`、`profiling/confidence.py` | `AssetProfiler`、`HanMetapathReasoner` | 接口+占位 |
| §5.4.1 | 无损优先检测（被动 CVE / 定向 nuclei / SCA） | `risk/passive_cve.py`、`risk/targeted_nuclei.py` | `PassiveCveMatcher`、`TargetedNucleiRunner` | 占位 |
| §5.4.2 | PentestGPT 只读无害验证状态机 | `risk/harmless_verify.py` | `HarmlessVerificationStateMachine` | 状态机骨架 |
| §5.4.3 | MulVAL 上下文风险定级 Rctx | `risk/mulval.py`、`risk/scoring.py` | `MulValReasoner`、`ContextRiskScorer` | 公式骨架 |
| §5.5.1 | 三级检测（签名 / 行为 / 溯源四引擎） | `detection/l1_signature.py`、`detection/l2_behavior/*`、`detection/l3_provenance/*` | `SignatureLayer`、`BiGruTrafficModel`、`DeviceAutoEncoder`、`UebaBaseline`、`UnicornSketch`、`KairosTgn`、`HolmesHsg`、`CaptainAdaptive` | 接口+占位 |
| §5.5.2 | 攻击链关联（HSG ≥3 战术阶段） | `detection/attack_chain.py` | `AttackChainCorrelator` | 规则骨架 |
| §5.5.3 | APT / 慢速攻击长窗狩猎 | `detection/apt_hunting.py` | `SlowAttackHunter`、`BeaconDetector` | 占位 |
| §6.1 | 6 角色智能体 | `agents/roles/*` | `OrchestratorAgent`、`ScoutAgent`、`AssessorAgent`、`SentinelAgent`、`ResponderAgent`、`AuditorAgent` | 角色骨架+注册表 |
| §6.2 / 附录 B | 编排内核与任务契约 | `agents/contract.py`、`agents/orchestration/*` | `AgentTaskContract`、`StateGraphOrchestrator`、`Checkpointer`、`ReliabilityPolicy`、`CriticReview` | 契约解析完成，编排占位 |
| §6.3 | MCP 工具注册表与三级记忆 | `agents/mcp/*`、`agents/memory/*` | `McpToolRegistry`、`McpToolSpec`、`WorkingMemory`、`EpisodicMemory`、`SemanticMemory` | 注册表可用 |
| §6.4 | 智能体自身安全护栏 | `agents/guardrails.py` | `AgentGuardrails`、`ActionQuota`、`DualSignPolicy` | 骨架 |
| §5.7.1 | 双通道 Hybrid Cyber-GraphRAG | `llm/rag/*` | `HybridCyberGraphRAG`、`LocalGraphRetriever`、`GlobalVectorRetriever`、`KnowledgeBase` | 接口+占位 |
| §5.7.2 | 四段式可解释卡片 + 六元组 | `llm/explain/*` | `ExplainCardBuilder`、`MachineReadableSextuple`、`ConfidenceCalibrator`、`CitationVerifier` | 模型完成，生成占位 |
| §5.7.3 | 模型网关与护栏 | `llm/gateway.py`、`llm/providers/*`、`llm/safety/*` | `LlmGateway`、`VllmProvider`、`EdgeProvider`、`CloudProvider`、`EchoStubProvider` | Echo 桩可用 |
| §5.8.1 | 零信任 PDP + 持续信任评分 Tscore | `zerotrust/pdp.py`、`zerotrust/trust_score.py` | `CasbinPdp`、`TrustScoreEngine` | 公式骨架 |
| §5.8.2 | 快慢双路径 + 三 PEP | `zerotrust/soar/*`、`zerotrust/pep/*` | `FastPathExecutor`、`SlowPathWorker`、`PacketFenceCoa`、`CiliumEbpfPolicy`、`OpenZitiSessionRevoker` | 接口+占位 |
| §5.8.3 / 附录 C | 处置分级、审批、验证回滚 | `zerotrust/approval.py`、`zerotrust/verification.py`、`zerotrust/soar/playbook.py` | `ApprovalMatrix`、`ResponseVerifier`、`Playbook`（YAML 加载） | 剧本加载完成 |
| §5.9 | 审计链 / 集成 / 报告引擎 | `compliance/audit/*`、`compliance/integration/*`、`compliance/reports/*` | `AuditChain`、`ImmudbClient`、`RingBuffer`、`Reconciler`、`ReportEngine`、`ChromiumRenderer`、`MarkdownRenderer` | Markdown 渲染骨架可用 |
| 附录 D | 北向开放接口 | `api/app.py`、`api/routes/*` | `create_app()` | 路由骨架完成 |
| §7.3 / §7.4 | 打点、看板、容量 | `observability/*` | `TraceContext`、`MetricPoint`、`DashboardService` | 骨架 |
| §7.1 | 综合测试集契约与加载 | `eval/dataset.py`、`eval/loaders.py`、`eval/synthetic.py`、`datasets/` | `Dataset`、`SampleRecord`、`GroundTruth`、`build_dataset_from_flows`、`UnswIotAdapter`、`generate_synthetic_dataset` | 可用（含合成集生成） |
| §7.2 | 指标口径与计算 | `eval/metrics.py` | `multiclass_report`、`binary_report`、`shadow_report`、`attribution_report`、`confusion_matrix` | 可用 |
| §5.1.2 | 预测器阶梯（评测适配层） | `eval/predictors.py` | `OraclePredictor`、`MajorityPredictor`、`RuleLibraryPredictor`、`LayeredFusionPredictor`、`TrainedFusionPredictor` | 全部可用；trained 支持训练、版本保存与冻结加载 |
| §7.1 / §5.3 | M1/M2/M3 评测编排与图谱播种 | `eval/runner.py` | `EvaluationRunner.evaluate_m1/m2/m3`、`seed_graph` | 可用 |
| §7.3 | CI 门禁与报告 | `eval/gate.py`、`eval/report.py` | `evaluate_gate`、`parse_thresholds`、`EvaluationReport`、`write_report` | 可用 |
| §5.3 | HAN 元路径可遍历化 | `profiling/han_metapaths.py` | `METAPATH_HOPS`（关系+方向）、`extract_paths`（逐跳累积）、`_resolve_label` | 启发式可用，注意力聚合占位 |
| §4.5 | 3+1 部署模式 | `config/deployment/*.yaml`、`core/config.py` | `DeploymentMode` | 配置完成 |
| §6.5 | 三视图工作台 | `frontend/src/views/*` | 任务视图 / 证据视图 / 审批视图 | 前端骨架 |
| §5.1.2 | L1 模型版本与运行时加载 | `fingerprint/model_artifact.py`、CLI `model train` / `ingest file --model-path` | `save_model`、`load_model` | 已实现并完成跨进程及端到端回归；见 docs/l1-model-runtime.md |

| §5.9 | 持久化审计与完整性验证 | `compliance/audit/database.py` | `DatabaseAuditChain` | PostgreSQL/SQLite 持久化、并发链追加、载荷摘要与头锚；外部 WORM 未接入 |
