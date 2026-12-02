"""FastAPI 应用工厂（设计方案 附录 D 北向开放接口清单）。

网关能力（限流/熔断/重试/灰度/多活）在生产由独立 API 网关承担（§5.9 / M15）；
框架阶段以中间件 + 依赖注入提供 trace 贯穿、统一异常与打点。
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from campus_aegis.api.middleware import register_middleware
from campus_aegis.api.oidc import validate_oidc_settings
from campus_aegis.api.routes import ROUTERS
from campus_aegis.api.routes.health import router as health_router
from campus_aegis.core.config import Settings, load_settings
from campus_aegis.core.logging import get_logger, setup_logging
from campus_aegis.platform.app import PlatformApp
from campus_aegis.platform.container import ServiceContainer, build_container
from campus_aegis.version import __version__

logger = get_logger(__name__)


def create_app(settings: Settings | None = None, container: ServiceContainer | None = None) -> FastAPI:
    """构造北向 API 应用。"""

    setup_logging()
    resolved_settings = settings or (container.settings if container else load_settings())
    validate_oidc_settings(resolved_settings)
    if resolved_settings.app.runtime_profile == "production" and resolved_settings.api.auth_mode != "token":
        from campus_aegis.core.errors import ConfigurationError
        raise ConfigurationError("Production API requires authenticated token mode")
    if resolved_settings.app.runtime_profile == "production" and resolved_settings.compliance.audit_backend == "memory":
        from campus_aegis.core.errors import ConfigurationError
        raise ConfigurationError("Production API requires persistent audit storage")
    if resolved_settings.app.runtime_profile == "production" and not resolved_settings.api.session_cookie_secure:
        from campus_aegis.core.errors import ConfigurationError
        raise ConfigurationError("Production browser sessions require secure cookies")
    resolved_container = container or build_container(resolved_settings)
    platform = PlatformApp(container=resolved_container).bootstrap()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        platform.start()
        logger.info("北向 API 已启动: prefix=%s mode=%s", resolved_settings.api.prefix, resolved_settings.app.deployment_mode.value)
        try:
            yield
        finally:
            platform.stop()

    api = FastAPI(
        title=f"{resolved_settings.app.name} 北向开放接口",
        description="CampusAegis 校园智盾 —— 附录 D 接口清单（框架骨架）",
        version=__version__,
        docs_url=resolved_settings.api.docs_url,
        openapi_url=f"{resolved_settings.api.prefix}/openapi.json",
        lifespan=lifespan,
    )
    api.state.container = resolved_container
    api.state.platform = platform
    api.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.api.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["x-trace-id"],
    )
    register_middleware(api)

    prefix = resolved_settings.api.prefix
    for router in ROUTERS:
        # 健康探针置于根路径，业务接口统一挂在 /api/v1 前缀下（附录 D）
        api.include_router(router, prefix="" if router is health_router else prefix)

    @api.get("/", tags=["meta"])
    def root() -> dict[str, Any]:
        return {
            "name": resolved_settings.app.name,
            "version": __version__,
            "prefix": prefix,
            "deployment_mode": resolved_settings.app.deployment_mode.value,
            "runtime_profile": resolved_settings.app.runtime_profile,
            "docs": resolved_settings.api.docs_url,
            "routes": sorted(api.openapi().get("paths", {})),
        }

    return api
