"""服务容器：统一装配与依赖注入（框架阶段无需任何外部中间件即可运行）。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from campus_aegis.core.config import Settings, load_settings
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import MetricsCollector
from campus_aegis.platform.bus import build_command_bus, build_event_bus

logger = get_logger(__name__)


class ServiceContainer:
    """惰性单例容器。

    用法：
        container = build_container()
        bus = container.get("event_bus")

    注册的服务名（框架基线）：
        settings / event_bus / command_bus / metrics / masking_gateway / ecs_normalizer / quality_auditor /
        graph_store / graph_cdc / adapter_registry / fingerprint_library / fusion_engine /
        shadow_engine / mapping_scheduler / asset_profiler / risk_pipeline / detection_pipeline /
        attack_chain_correlator / tool_registry / agent_registry / orchestrator / llm_gateway /
        rag / trust_engine / pdp / playbook_registry / soar_engine / approval_matrix /
        audit_chain / report_engine / metric_catalog
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or load_settings()
        self._factories: dict[str, Callable[[ServiceContainer], Any]] = {}
        self._instances: dict[str, Any] = {}
        self._register_defaults()

    # -- 基础 ------------------------------------------------------------------------
    @property
    def settings(self) -> Settings:
        return self._settings

    def register(self, name: str, factory: Callable[[ServiceContainer], Any], *, override: bool = False) -> None:
        if name in self._factories and not override:
            raise ValueError(f"服务重复注册: {name}")
        self._factories[name] = factory
        self._instances.pop(name, None)

    def register_instance(self, name: str, instance: Any, *, override: bool = True) -> None:
        """直接注入实例（测试替身 / 生产实现替换）。"""

        self._factories[name] = lambda _c: instance
        self._instances[name] = instance

    def has(self, name: str) -> bool:
        return name in self._factories

    def get(self, name: str) -> Any:
        if name in self._instances:
            return self._instances[name]
        if name not in self._factories:
            raise KeyError(f"服务未注册: {name}（现有: {sorted(self._factories)}）")
        instance = self._factories[name](self)
        self._instances[name] = instance
        return instance

    def service_names(self) -> list[str]:
        return sorted(self._factories)

    def close_resources(self) -> None:
        """Close lazily created connection pools without instantiating absent services."""
        for name, instance in list(self._instances.items()):
            close = getattr(instance, "close", None)
            if callable(close):
                try:
                    close()
                finally:
                    self._instances.pop(name, None)

    def eager_load(self, names: list[str] | None = None) -> dict[str, str]:
        """预加载服务并返回状态摘要（供 `aegis doctor` 使用）。"""

        result: dict[str, str] = {}
        for name in names or self.service_names():
            try:
                self.get(name)
                result[name] = "ok"
            except Exception as exc:  # noqa: BLE001 - doctor 需要汇总所有失败
                result[name] = f"error: {type(exc).__name__}: {exc}"
        return result

    # -- 默认装配 ---------------------------------------------------------------------
    def _register_defaults(self) -> None:  # noqa: C901 - 装配集中处，便于对照设计文档
        reg = self.register

        reg("settings", lambda c: c.settings)
        reg("event_bus", lambda c: build_event_bus(c.settings))
        reg("command_bus", lambda c: build_command_bus(c.settings))
        reg("metrics", lambda c: MetricsCollector())

        # L2 数据治理（§5.9 / §4.2）
        reg("masking_gateway", lambda c: _import("campus_aegis.ingestion.governance.masking", "build_masking_gateway")(c.settings))
        reg("ecs_normalizer", lambda c: _import("campus_aegis.ingestion.governance.normalize", "EcsNormalizer")())
        reg("quality_auditor", lambda c: _import("campus_aegis.ingestion.governance.quality", "QualityAuditor")(c.settings))
        reg("evidence_store", lambda c: _import("campus_aegis.evidence.store", "EvidenceStore")(c))

        # L1 适配器注册表（§4.4）
        reg("adapter_registry", lambda c: _import("campus_aegis.ingestion.registry", "build_adapter_registry")())
        reg("ingest_pipeline", lambda c: _import("campus_aegis.ingestion.pipeline", "IngestPipeline")(c))

        # L4 图谱（§5.2）
        reg("graph_store", lambda c: _import("campus_aegis.graph.store", "build_graph_store")(c.settings))
        reg("graph_cdc", lambda c: _import("campus_aegis.graph.cdc", "CdcGraphWriter")(c.get("graph_store"), c.get("event_bus")))
        reg("entity_anchor", lambda c: _import("campus_aegis.graph.anchoring", "EntityAnchor")())

        # L3 指纹（§5.1）
        reg("fingerprint_library", lambda c: _import("campus_aegis.fingerprint.library", "FingerprintLibrary")(c.settings))
        reg("modality_extractors", lambda c: _import("campus_aegis.fingerprint.modalities", "build_extractors")(c.settings))
        reg("fusion_engine", lambda c: _import("campus_aegis.fingerprint.fusion", "LayeredFusion")(c))
        reg("shadow_engine", lambda c: _import("campus_aegis.fingerprint.shadow", "FiveWayDiffEngine")(c))

        # T2 测绘（§5.2.1）
        reg("mapping_scheduler", lambda c: _import("campus_aegis.mapping.scheduler", "MappingScheduler")(c))

        # T3 画像（§5.3）
        reg("asset_profiler", lambda c: _import("campus_aegis.profiling.five_dimensions", "AssetProfiler")(c))
        reg("han_reasoner", lambda c: _import("campus_aegis.profiling.han_metapaths", "HanMetapathReasoner")(c))

        # T4 风险（§5.4）
        reg("risk_pipeline", lambda c: _import("campus_aegis.risk.pipeline", "RiskAssessmentPipeline")(c))

        # T5 检测（§5.5）
        reg("detection_pipeline", lambda c: _import("campus_aegis.detection.pipeline", "DetectionPipeline")(c))
        reg("attack_chain_correlator", lambda c: _import("campus_aegis.detection.attack_chain", "AttackChainCorrelator")(c))

        # T6 智能体（§6）
        reg("tool_registry", lambda c: _import("campus_aegis.agents.mcp.registry", "build_tool_registry")(c))
        reg("agent_registry", lambda c: _import("campus_aegis.agents.registry", "build_agent_registry")(c))
        reg("guardrails", lambda c: _import("campus_aegis.agents.guardrails", "AgentGuardrails")(c))
        reg("checkpointer", lambda c: _import("campus_aegis.agents.orchestration.checkpointer", "build_checkpointer")(c.settings))
        reg("orchestrator", lambda c: _import("campus_aegis.agents.orchestration.state_machine", "build_orchestrator")(c))

        # T7 LLM / RAG（§5.7）
        reg("llm_gateway", lambda c: _import("campus_aegis.llm.gateway", "build_llm_gateway")(c.settings, c))
        reg("rag", lambda c: _import("campus_aegis.llm.rag.hybrid", "HybridCyberGraphRAG")(c))
        reg("explain_builder", lambda c: _import("campus_aegis.llm.explain.card", "ExplainCardBuilder")(c))

        # T8 零信任（§5.8）
        reg("trust_engine", lambda c: _import("campus_aegis.zerotrust.trust_score", "TrustScoreEngine")(c))
        reg("pdp", lambda c: _import("campus_aegis.zerotrust.pdp", "build_pdp")(c.settings))
        reg("pep_registry", lambda c: _import("campus_aegis.zerotrust.pep.registry", "build_pep_registry")(c))
        reg("playbook_registry", lambda c: _import("campus_aegis.zerotrust.soar.playbook", "build_playbook_registry")(c))
        reg("soar_engine", lambda c: _import("campus_aegis.zerotrust.soar.engine", "SoarEngine")(c))
        reg("approval_matrix", lambda c: _import("campus_aegis.zerotrust.approval", "ApprovalMatrix")(c))
        reg("receipt_store", lambda c: _import("campus_aegis.zerotrust.receipts", "ReceiptStore")(
            _resolve_path(c.settings, c.settings.zerotrust.receipt_database_path)))
        reg("response_verifier", lambda c: _import("campus_aegis.zerotrust.verification", "ResponseVerifier")(c))

        # T9 合规（§5.9）
        reg("audit_chain", lambda c: _import("campus_aegis.compliance.audit.chain", "build_audit_chain")(c.settings))
        reg("report_engine", lambda c: _import("campus_aegis.compliance.reports.engine", "ReportEngine")(c))
        reg("integration_gateway", lambda c: _import("campus_aegis.compliance.integration.gateway", "IntegrationGateway")(c))

        # 运营与评估纵贯（§7.3）：台账带实测值持久化，评测/CLI/看板跨进程共享同一份 actuals
        reg("metric_catalog", lambda c: _import("campus_aegis.observability.metrics_registry", "MetricCatalog")(persist_path=c.settings.metrics_persist_path()))
        reg("tracer", lambda c: _import("campus_aegis.observability.tracing", "Tracer")(c.settings))
        reg("dashboard", lambda c: _import("campus_aegis.observability.dashboard", "DashboardService")(c))


def _resolve_path(settings: Settings, value: str) -> Any:
    """相对路径按项目根解析（与审批库/证据库一致）。"""

    from pathlib import Path

    path = Path(value).expanduser()
    return path if path.is_absolute() else settings.config_dir.parent / path


def _import(module: str, attr: str) -> Any:
    """按需导入，避免容器初始化时加载全部子系统。"""

    import importlib

    return getattr(importlib.import_module(module), attr)


def build_container(settings: Settings | None = None) -> ServiceContainer:
    """构造容器（唯一入口）。"""

    return ServiceContainer(settings)
