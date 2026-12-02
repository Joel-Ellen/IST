"""API 中间件与异常处理（设计方案 §5.9 / M15：限流、熔断、审计、trace 贯穿）。"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from campus_aegis.core.errors import CampusAegisError
from campus_aegis.core.ids import new_trace_id
from campus_aegis.core.logging import bind_context, get_logger
from campus_aegis.core.metrics import emit as emit_metric

logger = get_logger(__name__)


def register_middleware(app: FastAPI) -> None:
    """注册 trace 中间件与统一异常处理。"""

    @app.middleware("http")
    async def trace_middleware(request: Request, call_next: Callable) -> Any:
        trace_id = request.headers.get("x-trace-id") or new_trace_id()
        bind_context(trace_id=trace_id)
        started = time.perf_counter()
        settings = request.app.state.container.settings
        public = {"/health", "/ready", settings.api.prefix+"/auth/login", settings.api.prefix+"/auth/oidc/status",
                  settings.api.prefix+"/auth/oidc/start", settings.api.prefix+"/auth/oidc/callback"}
        if settings.api.auth_mode == "token" and request.url.path not in public:
            import hashlib
            header = request.headers.get("authorization", "")
            token = header[7:] if header.lower().startswith("bearer ") else ""
            principal = settings.api.token_principals.get(hashlib.sha256(token.encode()).hexdigest()) if token else None
            role = principal
            if not principal and token and settings.api.oidc_issuer:
                from campus_aegis.api.oidc import introspect_principal

                identity = await introspect_principal(settings.api, token)
                if identity is not None:
                    principal, role, _ = identity
            if not principal:
                from campus_aegis.api.sessions import SessionStore
                user = SessionStore(settings).resolve(request.cookies.get("aegis_session"))
                if user:
                    from urllib.parse import urlsplit
                    origin = request.headers.get("origin")
                    if origin and (urlsplit(origin).netloc != request.headers.get("host") or urlsplit(origin).scheme != request.url.scheme):
                        return JSONResponse(status_code=403, content={"error": {"code": "cross_origin_session"}})
                    import hmac
                    principal, role = user["username"], user["role"]
                    if request.method not in {"GET", "HEAD", "OPTIONS"} and not hmac.compare_digest(request.headers.get("x-csrf-token", ""), user["csrf"]):
                        return JSONResponse(status_code=403, content={"error": {"code": "csrf_failed"}})
            if not principal:
                return JSONResponse(status_code=401, headers={"WWW-Authenticate": "Bearer", "x-trace-id": trace_id},
                                    content={"error": {"code": "unauthenticated", "message": "Valid bearer token required"}})
            action = "read" if request.method in {"GET", "HEAD", "OPTIONS"} else "write"
            if request.url.path.endswith(("/graph/query", "/evidence/resolve")):
                action = "read"
            # /audit/verify 是只读完整性校验（不是执行动作），其余 verify/run/generate 视为执行
            if request.url.path.endswith(("/run", "/generate")) or (
                request.url.path.endswith("/verify") and not request.url.path.endswith("/audit/verify")
            ):
                action = "execute"
            decision = request.app.state.container.get("pdp").decide(subject=role, domain="campus", object=request.url.path, action=action)
            if request.url.path in {settings.api.prefix+"/auth/session", settings.api.prefix+"/auth/logout",
                                     settings.api.prefix+"/auth/permissions"}:
                decision.effect = "allow"
                decision.reason = "authenticated_session_lifecycle"
            request.app.state.container.get("audit_chain").append(
                category="api_access", actor=principal, action=f"{request.method} {request.url.path}",
                params={"effect": decision.effect, "reason": decision.reason}, severity="info" if decision.allowed else "warning")
            if not decision.allowed:
                return JSONResponse(status_code=403, headers={"x-trace-id": trace_id}, content={"error": {"code": "permission_denied", "message": decision.reason}})
            request.state.principal = principal
            request.state.role = role
            # Legacy route guards must consume the authenticated principal, never an asserted role.
            request.scope["headers"] = [(k, v) for k, v in request.scope["headers"] if k.lower() != b"x-agent-role"] + [(b"x-agent-role", role.encode())]
            if hasattr(request, "_headers"):
                del request._headers
        response = await call_next(request)
        latency_ms = (time.perf_counter() - started) * 1000
        response.headers["x-trace-id"] = trace_id
        emit_metric(
            "m15.api_latency_ms",
            latency_ms,
            unit="ms",
            labels={"path": request.url.path, "method": request.method, "status": str(response.status_code)},
            trace_id=trace_id,
        )
        emit_metric(
            "m15.api_success",
            1.0 if response.status_code < 500 else 0.0,
            labels={"path": request.url.path, "status": str(response.status_code)},
            trace_id=trace_id,
        )
        return response

    @app.exception_handler(CampusAegisError)
    async def campus_error_handler(request: Request, exc: CampusAegisError) -> JSONResponse:
        logger.warning("API 错误 %s %s → %s: %s", request.method, request.url.path, exc.code, exc.message)
        _audit_api_error(request, exc)
        return JSONResponse(status_code=exc.http_status, content={"error": exc.to_dict(), "path": request.url.path})

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("未处理异常 %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(status_code=500, content={"error": {"code": "internal_error", "message": "Internal server error"}, "path": request.url.path})


def _audit_api_error(request: Request, exc: CampusAegisError) -> None:
    container = getattr(request.app.state, "container", None)
    if container is None:
        return
    try:
        container.get("audit_chain").append(
            category="api_access",
            actor=request.headers.get("x-agent-role", "api_client"),
            action=f"{request.method} {request.url.path}",
            params={"code": exc.code, "message": exc.message, "status": exc.http_status},
            severity="warning" if exc.http_status >= 400 else "info",
        )
    except Exception as audit_exc:  # noqa: BLE001
        logger.debug("API 错误审计失败: %s", audit_exc)
