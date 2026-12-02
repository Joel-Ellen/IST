"""FastAPI 依赖注入。"""

from __future__ import annotations

from typing import Any

from fastapi import Request

from campus_aegis.platform.container import ServiceContainer


def get_container(request: Request) -> ServiceContainer:
    """从 app.state 取服务容器。"""

    container: ServiceContainer = request.app.state.container
    return container


def get_service(request: Request, name: str) -> Any:
    return get_container(request).get(name)