"""Browser login and session lifecycle. No built-in identities."""
import base64
import hashlib
import hmac
import secrets
import time
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, SecretStr

from campus_aegis.api.deps import get_container
from campus_aegis.api.sessions import SessionStore, csrf

router=APIRouter(prefix="/auth",tags=["auth"])


class Login(BaseModel):
    username: str=Field(min_length=1,max_length=128)
    password: SecretStr


@router.get("/oidc/status")
def oidc_status(response: Response, container=Depends(get_container)):
    response.headers["Cache-Control"] = "no-store"
    return {"enabled": bool(container.settings.api.oidc_redirect_uri)}


@router.get("/oidc/start")
def oidc_start(container=Depends(get_container)):
    api = container.settings.api
    if not api.oidc_redirect_uri:
        raise HTTPException(404, "Browser SSO is not configured")
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    query = urlencode({"client_id": api.oidc_client_id, "response_type": "code", "scope": "openid",
                       "redirect_uri": api.oidc_redirect_uri, "state": state,
                       "code_challenge": challenge, "code_challenge_method": "S256"})
    response = RedirectResponse(api.oidc_issuer.rstrip("/") + "/protocol/openid-connect/auth?" + query, 303)
    response.set_cookie("aegis_oidc", state + "." + verifier, httponly=True,
                        secure=api.session_cookie_secure, samesite="lax", max_age=300,
                        path=api.prefix + "/auth/oidc/callback")
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/oidc/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "", container=Depends(get_container)):
    from campus_aegis.api.oidc import exchange_authorization_code, introspect_principal

    api = container.settings.api
    if not api.oidc_redirect_uri:
        raise HTTPException(404, "Browser SSO is not configured")
    flow = request.cookies.get("aegis_oidc", "")
    expected, _, verifier = flow.partition(".")
    if (not expected or not verifier or not 1 <= len(code) <= 4096 or len(state) > 128
            or not hmac.compare_digest(expected.encode(), state.encode())):
        raise HTTPException(400, "Invalid SSO callback")
    access_token = await exchange_authorization_code(api, code, verifier)
    identity = await introspect_principal(api, access_token) if access_token else None
    if identity is None:
        raise HTTPException(401, "SSO identity could not be verified")
    principal, role, expires = identity
    container.get("audit_chain").append(category="api_access", actor=principal, action="oidc.login")
    token = SessionStore(container.settings).create_oidc_session(principal, role, expires)
    response = RedirectResponse("/", 303)
    response.delete_cookie("aegis_oidc", path=api.prefix + "/auth/oidc/callback",
                           httponly=True, secure=api.session_cookie_secure, samesite="lax")
    response.set_cookie("aegis_session", token, httponly=True, secure=api.session_cookie_secure, samesite="strict",
                        path=api.prefix, max_age=max(0, min(api.session_ttl_s, int(expires - time.time()))))
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/login")
def login(payload: Login,request: Request,response: Response,container=Depends(get_container)):
    origin=request.headers.get("origin")
    if origin and (urlsplit(origin).netloc!=request.headers.get("host") or urlsplit(origin).scheme!=request.url.scheme):
        raise HTTPException(403,"Cross-origin login is not allowed")
    store=SessionStore(container.settings)
    token=store.login(payload.username,payload.password.get_secret_value())
    container.get("audit_chain").append(category="api_access",actor=payload.username,action="login",params={"success":bool(token)})
    if token is None:
        raise HTTPException(401,"Invalid credentials or temporarily locked account")
    response.set_cookie("aegis_session",token,httponly=True,secure=container.settings.api.session_cookie_secure,samesite="strict",path=container.settings.api.prefix,max_age=container.settings.api.session_ttl_s)
    response.headers["Cache-Control"]="no-store"
    return store.resolve(token)


@router.get("/session")
def current(request: Request,response: Response,container=Depends(get_container)):
    user=SessionStore(container.settings).resolve(request.cookies.get("aegis_session"))
    if not user:
        raise HTTPException(401,"Session expired")
    response.headers["Cache-Control"]="no-store"
    return user


#: 工作台菜单 → 其数据入口路径（可见性由 PDP 按角色计算，与后端强制点同一策略，§5.8.1 / §6.5）
MENU_PATHS: dict[str, str] = {
    "assets": "/api/v1/assets",
    "dashboard": "/api/v1/meta/dashboard",
    # 任务页实际读取 /api/v1/jobs（TaskView），可见性必须按同一数据入口计算
    "tasks": "/api/v1/jobs",
    "agent_tasks": "/api/v1/tasks",
    "evidence": "/api/v1/evidence",
    "approvals": "/api/v1/approvals",
    "audit": "/api/v1/audit",
    "graph": "/api/v1/graph/query",
    "risk": "/api/v1/risks",
    "alerts": "/api/v1/alerts",
    "incidents": "/api/v1/incidents",
    "reports": "/api/v1/meta/metrics",
}


@router.get("/permissions")
def permissions(request: Request, container=Depends(get_container)):
    """当前角色的菜单可见性（§5.8.1 最小权限；后端 PDP 始终是强制点，这里只做 UX 裁剪）。"""

    role=getattr(request.state,"role",None)
    if role is None:
        # 本地档（auth_mode=disabled）无会话主体：菜单全部可见，由后端强制点兜底
        return {"role":None,"menus":{name:True for name in (*MENU_PATHS, "report_generate")}}
    pdp=container.get("pdp")
    menus={name:pdp.decide(subject=role,domain="campus",object=path,action="read").allowed for name,path in MENU_PATHS.items()}
    menus["report_generate"] = pdp.decide(
        subject=role, domain="campus", object=f"{container.settings.api.prefix}/reports/generate", action="execute"
    ).allowed
    return {"role":role,"menus":menus}


@router.post("/logout")
def logout(request: Request,response: Response,container=Depends(get_container)):
    token=request.cookies.get("aegis_session","")
    if not token or not hmac.compare_digest(request.headers.get("x-csrf-token",""),csrf(token)):
        raise HTTPException(403,"CSRF verification failed")
    SessionStore(container.settings).revoke(token)
    response.delete_cookie("aegis_session",path=container.settings.api.prefix)
    response.headers["Cache-Control"]="no-store"
    return {"logged_out":True}
