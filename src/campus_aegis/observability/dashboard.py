"""指标看板数据服务（设计方案 §7.3：19 项指标实时看板 + 月度验收报告）。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.timeutils import utcnow

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer


class DashboardService:
    """看板聚合（框架阶段：内存聚合，供 `/api/v1/dashboard` 与大屏使用）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def snapshot(self) -> dict[str, Any]:
        """输出大屏/工作台所需的聚合视图。"""

        if self.container is None:
            return {"generated_at": utcnow().isoformat(), "status": "no_container"}
        catalog = self.container.get("metric_catalog")
        collector = self.container.get("metrics")
        payload: dict[str, Any] = {
            "generated_at": utcnow().isoformat(),
            "deployment_mode": self.container.settings.app.deployment_mode.value,
            "runtime_profile": self.container.settings.app.runtime_profile,
            "metrics": catalog.report(),
            "instrumentation": collector.snapshot(),
            "graph": self.container.get("graph_store").snapshot(),
            "bus": self.container.get("event_bus").stats(),
            "audit": self.container.get("audit_chain").stats(),
        }
        for name, key in (
            ("agents", "agent_registry"),
            ("tools", "tool_registry"),
            ("playbooks", "playbook_registry"),
            ("adapters", "adapter_registry"),
        ):
            registry = self.container.get(key)
            payload[name] = {"count": registry.count()}
        payload["soar"] = self.container.get("soar_engine").stats()
        payload["orchestrator"] = self.container.get("orchestrator").stats()
        payload["detection"] = self.container.get("detection_pipeline").stats()
        return payload

    def monthly_acceptance(self) -> dict[str, Any]:
        """月度验收报告数据（Auditor 自动生成，M18）。"""

        if self.container is None:
            return {}
        catalog = self.container.get("metric_catalog")
        return {
            "period": utcnow().strftime("%Y-%m"),
            "metrics": catalog.report(),
            "counts": catalog.validate_counts(),
            "actuals": catalog.actuals(),
        }