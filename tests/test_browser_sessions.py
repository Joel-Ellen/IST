"""Browser authentication, CSRF, revocation and real role enforcement."""
import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.api.sessions import SessionStore
from campus_aegis.core.config import load_settings
from campus_aegis.platform.container import build_container


@pytest.fixture
def browser(tmp_path):
    settings=load_settings()
    settings.api.auth_mode="token"
    settings.api.session_cookie_secure=False
    settings.api.session_database_path=str(tmp_path / "sessions.sqlite3")
    store=SessionStore(settings)
    store.create_user("operator", "test-password-only-123", "scout")
    with TestClient(create_app(settings=settings,container=build_container(settings))) as client:
        yield client,store


def test_login_session_csrf_permissions_and_logout(browser):
    client,store=browser
    assert client.get("/api/v1/jobs").status_code==401
    response=client.post("/api/v1/auth/login",json={"username":"operator","password":"test-password-only-123"})
    assert response.status_code==200,response.text
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "SameSite=strict" in response.headers["set-cookie"]
    user=response.json()
    assert user["username"]=="operator" and user["role"]=="scout"
    assert client.get("/api/v1/auth/session").json()["csrf"]==user["csrf"]
    assert client.get("/api/v1/auth/session",headers={"Origin":"https://untrusted.invalid"}).status_code==403
    assert client.get("/api/v1/jobs").status_code==200
    assert client.get("/api/v1/audit").status_code==403
    body={"kind":"identifications.reconcile","payload":{"limit":1}}
    assert client.post("/api/v1/jobs",json=body).status_code==403
    assert client.post("/api/v1/jobs",json=body,headers={"x-csrf-token":user["csrf"]}).status_code==202
    assert client.post("/api/v1/auth/logout",headers={"x-csrf-token":user["csrf"]}).status_code==200
    assert client.get("/api/v1/auth/session").status_code==401


def test_disabled_user_revokes_session_and_bad_credentials_are_generic(browser):
    client,store=browser
    bad=client.post("/api/v1/auth/login",json={"username":"operator","password":"wrong"})
    missing=client.post("/api/v1/auth/login",json={"username":"missing","password":"wrong"})
    assert bad.status_code==missing.status_code==401 and bad.json()==missing.json()
    assert client.post("/api/v1/auth/login",json={"username":"operator","password":"test-password-only-123"}).status_code==200
    store.disable("operator")
    assert client.get("/api/v1/jobs").status_code==401


def test_cross_origin_login_is_rejected(browser):
    client,_=browser
    response=client.post("/api/v1/auth/login",json={"username":"operator","password":"test-password-only-123"},headers={"Origin":"https://untrusted.invalid"})
    assert response.status_code==403


def test_expiry_and_persistent_account_lock(browser):
    from campus_aegis.platform.database import connect
    client,store=browser
    response=client.post("/api/v1/auth/login",json={"username":"operator","password":"test-password-only-123"})
    assert response.status_code==200
    with connect(store.target) as db:
        db.execute("UPDATE auth_sessions SET expires=0")
    assert client.get("/api/v1/auth/session").status_code==401
    for _ in range(5):
        assert client.post("/api/v1/auth/login",json={"username":"operator","password":"wrong"}).status_code==401
    assert client.post("/api/v1/auth/login",json={"username":"operator","password":"test-password-only-123"}).status_code==401

def test_oidc_callback_binds_state_and_caps_session_lifetime(tmp_path, monkeypatch):
    import time
    from urllib.parse import parse_qs, urlsplit

    from pydantic import SecretStr

    settings = load_settings(use_env=False)
    settings.api.auth_mode = "token"
    settings.api.session_cookie_secure = False
    settings.api.session_database_path = str(tmp_path / "oidc-sessions.sqlite3")
    settings.api.oidc_issuer = "http://127.0.0.1:8443/realms/lab"
    settings.api.oidc_client_id = "lab"
    settings.api.oidc_client_secret = SecretStr("test-only")
    settings.api.oidc_role_map = {"lab": "scout"}
    callback = "/api/v1/auth/oidc/callback"
    settings.api.oidc_redirect_uri = "http://testserver" + callback
    calls = []
    expiry = int(time.time()) + 120

    async def exchange(api, code, verifier):
        assert code == "test-code" and len(verifier) >= 43
        calls.append(code)
        return "access-token"

    async def introspect(api, token):
        assert token == "access-token"
        return "oidc:lab-user", "scout", expiry

    monkeypatch.setattr("campus_aegis.api.oidc.exchange_authorization_code", exchange)
    monkeypatch.setattr("campus_aegis.api.oidc.introspect_principal", introspect)
    with TestClient(create_app(settings=settings)) as client:
        assert client.get("/api/v1/auth/oidc/status").json() == {"enabled": True}
        start = client.get("/api/v1/auth/oidc/start", follow_redirects=False)
        params = parse_qs(urlsplit(start.headers["location"]).query)
        assert params["code_challenge_method"] == ["S256"]
        assert client.get(callback, params={"code": "test-code", "state": "wrong"}).status_code == 400
        assert not calls
        parameters = {"code": "test-code", "state": params["state"][0]}
        assert client.get(callback, params=parameters, follow_redirects=False).status_code == 303
        session = client.get("/api/v1/auth/session").json()
        assert session["expires"] == expiry and session["role"] == "scout"
        assert client.get(callback, params=parameters).status_code == 400
        assert calls == ["test-code"]
