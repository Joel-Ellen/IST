"""健康检查与平台摘要。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response

from campus_aegis.api.deps import get_container
from campus_aegis.platform.app import PlatformApp
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(tags=["health"])


@router.get("/health")
def health(request: Request, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """存活探针 + 关键子系统摘要。

    ``started`` 必须反映真实生命周期：优先复用 lifespan 创建的 PlatformApp
    （``api.state.platform``），仅在没有应用上下文时才新建实例。
    """

    platform = getattr(request.app.state, "platform", None)
    app = platform if platform is not None else PlatformApp(container=container)
    return {"status": "ok", **app.health()}


@router.get("/ready")
def ready(response: Response, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """Core assembly and live bus readiness; failures must remove this instance from routing."""

    status = container.eager_load(["event_bus", "graph_store", "tool_registry", "agent_registry", "playbook_registry", "audit_chain", "metric_catalog"])
    bus_ready = status["event_bus"] == "ok" and container.get("event_bus").ready()
    command_bus = container.get("command_bus")
    command_bus_ready = True
    if command_bus is not None:
        command_bus_ready = command_bus.ready()
    result = all(v == "ok" for v in status.values()) and bus_ready and command_bus_ready
    if not result:
        response.status_code = 503
    return {"ready": result, "services": status, "bus_ready": bus_ready, "command_bus_ready": command_bus_ready}
