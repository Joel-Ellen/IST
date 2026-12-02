# 架构说明（代码框架视角）

本文件描述代码框架如何承载设计方案 §4 的分层架构与两条核心闭环，供后续开发对照。

## 1. 运行时装配

`campus_aegis.platform.container.ServiceContainer` 是唯一的装配点：

1. `core.config.load_settings()` 读取 `config/settings.yaml` + `config/deployment/<mode>.yaml` + 环境变量（`AEGIS_*`），产出强类型 `Settings`；
2. 容器按配置注册：事件总线（`platform.bus`）、图存储（`graph.store`）、脱敏网关（`ingestion.governance.masking`）、审计链（`compliance.audit.chain`）、MCP 工具注册表（`agents.mcp.registry`）、智能体注册表（`agents.registry`）、指标台账（`observability.metrics_registry`）；
3. `platform.app.PlatformApp` 负责生命周期：`bootstrap() → start() → stop()`，并在启动时打印 `doctor` 级别的健康摘要。

> 框架阶段所有外部中间件（Kafka/NATS/Redis/NebulaGraph/ClickHouse/Milvus/immudb/vLLM）均通过 **接口 + 内存实现** 注入，默认无需任何外部服务即可运行与测试。

## 2. 数据流

```text
L1 适配器 (ingestion.adapters.*)
   └─> IngestPipeline: mask(PII) -> normalize(ECS) -> quality(稽核) -> publish(EventBus)
          └─> EventBus (platform.bus: InMemoryBus | KafkaBus | NatsBus)
                 ├─> fingerprint  (T1 四模态识别 / 影子差分)
                 ├─> graph.cdc    (T2 秒级图更新, Device_UUID 锚定)
                 ├─> detection    (T5 三级检测 / 溯源四引擎)
                 └─> agents       (T6 任务契约驱动的智能体协同)
                        ├─> risk (T4)      ├─> llm (T7)      └─> zerotrust (T8)
                                                                        └─> compliance.audit (T9)
```

## 3. 闭环一：影子资产发现 → 纳管（§4.3, M3）

参与方：`ingestion.adapters.s01_mirror_traffic` / `s04_dhcp_dns_ndp` → `fingerprint.shadow.FiveWayDiffEngine`
→ `agents.roles.scout.ScoutAgent` → `fingerprint.fusion.LayeredFusion` → `graph.store.GraphStore.upsert_asset`
→ `agents.roles.assessor.AssessorAgent.preflight` → `agents.orchestration.state_machine` 提交纳管工单
→ 低置信度转 `api.routes.assets` 人工复核工作台。

## 4. 闭环二：攻击检测 → 快慢双路径处置 → 审计（§6.6, M8/M11/M12）

参与方：`detection.*`（L1 签名 / L2 行为 / L3 溯源四引擎）→ `agents.roles.sentinel.SentinelAgent`
→ `llm.rag.hybrid.HybridCyberGraphRAG`（2 跳子图 + 全局社区摘要）→ `agents.roles.orchestrator`（critic 复核）
→ 快路径 `zerotrust.soar.fast_path.FastPathExecutor`（预编译原子剧本，三 PEP 并行，P50 1.85s）
→ 慢路径 `zerotrust.soar.slow_path.SlowPathWorker`（3–8s 异步可解释调查卡片）
→ `zerotrust.verification`（处置验证 / 回滚）→ `compliance.audit.chain`（immudb Merkle 归档）。

## 5. 可靠性与护栏（§6.2 / §6.4）

- 工具幂等键：`idempotency_key = f"{task_id}:{step_index}"`（`agents.contract.TaskStep`）；
- 重试：指数退避 ≤3 次；子 Agent 超时 3s 自动切换备用 Worker（`agents.orchestration.reliability`）；
- 检查点：`agents.orchestration.checkpointer`（框架阶段为内存实现，生产接 Redis/Kafka）；
- 降级链：智能体 → 规则引擎 → 人工工单；
- 护栏：`agents.guardrails`（最小权限 ABAC、动作白名单与配额、双签、提示注入检测、污点标记、实时监督熔断）。

## 6. 指标与可观测（§7.3）

`observability.metrics_registry.METRICS` 定义 M1–M19 的阈值、设计目标值、责任子系统、打点名与验证方法；
`observability.tracing` 负责 `trace_id` 贯穿与 t0–t4 时延打点；`observability.dashboard` 输出看板数据（框架阶段为内存聚合）。