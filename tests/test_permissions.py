"""权限可见性：菜单可见性由同一 PDP 计算，后端强制点不变（§5.8.1 / §6.5）。"""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from test_backend_closure import setup_container


def token_settings(settings, roles: dict[str, str]):
    settings.api.auth_mode = "token"
    settings.api.token_principals = {hashlib.sha256(tok.encode()).hexdigest(): role for tok, role in roles.items()}
    return settings


def headers(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def test_permissions_by_role_derived_from_pdp(tmp_path):
    container, settings = setup_container(tmp_path)
    token_settings(settings, {"scout-tok": "scout", "auditor-tok": "auditor",
                              "sentinel-tok": "sentinel", "orchestrator-tok": "orchestrator"})
    from campus_aegis.api.app import create_app

    with TestClient(create_app(settings=settings, container=container)) as client:
        scout = client.get("/api/v1/auth/permissions", headers=headers("scout-tok")).json()
        assert scout["role"] == "scout"
        assert scout["menus"]["assets"] is True and scout["menus"]["graph"] is True
        assert scout["menus"]["audit"] is False  # 审计链仅 auditor 可读
        assert scout["menus"]["tasks"] is True  # 任务页数据入口 /api/v1/jobs

        auditor = client.get("/api/v1/auth/permissions", headers=headers("auditor-tok")).json()
        assert auditor["menus"]["audit"] is True and auditor["menus"]["dashboard"] is True
        assert auditor["menus"]["tasks"] is False  # auditor 无任务读策略

        sentinel = client.get("/api/v1/auth/permissions", headers=headers("sentinel-tok")).json()
        assert sentinel["menus"]["tasks"] is True and sentinel["menus"]["evidence"] is True
        assert sentinel["menus"]["approvals"] is False

        # 菜单可见性与 TaskView 实际调用的 /api/v1/jobs 一致，避免"有菜单打不开页"
        orchestrator = client.get("/api/v1/auth/permissions", headers=headers("orchestrator-tok")).json()
        assert orchestrator["menus"]["tasks"] is True and orchestrator["menus"]["assets"] is False
        assert client.get("/api/v1/jobs", headers=headers("orchestrator-tok")).status_code == 200


def test_permissions_endpoint_not_blocked_by_pdp(tmp_path):
    """菜单查询本身必须放行（否则前端无法计算可见性）。"""

    container, settings = setup_container(tmp_path)
    token_settings(settings, {"any-tok": "scout"})
    from campus_aegis.api.app import create_app

    with TestClient(create_app(settings=settings, container=container)) as client:
        assert client.get("/api/v1/auth/permissions", headers=headers("any-tok")).status_code == 200
        assert client.get("/api/v1/auth/permissions").status_code == 401  # 未认证仍拒绝


def test_backend_enforcement_matches_visibility(tmp_path):
    """可见性只是 UX 裁剪：未授权路径的直接请求仍被 403 拒绝。"""

    container, settings = setup_container(tmp_path)
    token_settings(settings, {"scout-tok": "scout"})
    from campus_aegis.api.app import create_app

    with TestClient(create_app(settings=settings, container=container)) as client:
        assert client.get("/api/v1/assets", headers=headers("scout-tok")).status_code == 200
        assert client.get("/api/v1/audit", headers=headers("scout-tok")).status_code == 403
        assert client.get("/api/v1/approvals", headers=headers("scout-tok")).status_code == 403


def test_local_mode_reports_all_menus_visible(tmp_path):
    container, settings = setup_container(tmp_path)
    settings.api.auth_mode = "disabled"
    from campus_aegis.api.app import create_app

    with TestClient(create_app(settings=settings, container=container)) as client:
        body = client.get("/api/v1/auth/permissions").json()
        assert body["role"] is None and all(body["menus"].values())


def test_auditor_can_list_audit_chain(tmp_path):
    """精确路径 /api/v1/audit 的读策略（此前 /* 只匹配子路径，列表端会默认拒绝）。"""

    container, settings = setup_container(tmp_path)
    token_settings(settings, {"auditor-tok": "auditor"})
    from campus_aegis.api.app import create_app

    with TestClient(create_app(settings=settings, container=container)) as client:
        assert client.get("/api/v1/audit", headers=headers("auditor-tok")).status_code == 200
        assert client.get("/api/v1/audit/verify", headers=headers("auditor-tok")).status_code == 200
