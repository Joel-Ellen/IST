"""Immutable annotations, stale-write protection and recoverable projection."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from campus_aegis.core.errors import ConflictError, GraphStoreError
from campus_aegis.fingerprint.identification import IdentificationService
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import AssetType
from campus_aegis.models.graph import NodeLabel
from test_backend_closure import setup_container


def confirm(service, decision, key="review", actor="operator"):
    return service.confirm("device", decision["id"], AssetType.SECURITY_CAMERA,
                           "Verified against physical inventory", ["inventory-record"],
                           actor=actor, idempotency_key=key)


def revise(service, decision, head, operation="correct", key="revision"):
    return service.revise_confirmation("device", decision["id"], expected_review_id=head["id"],
        operation=operation, asset_type=AssetType.DC_SERVER if operation == "correct" else None,
        reason="Verified amended inventory", evidence_ids=["amended-record"], actor="reviewer", idempotency_key=key)


def revision_contract(service, decision):
    original = confirm(service, decision)
    corrected = revise(service, decision, original)
    assert revise(service, decision, original) == corrected
    with pytest.raises(ConflictError, match="changed"):
        revise(service, decision, original, operation="revoke", key="stale")
    revoked = revise(service, decision, corrected, operation="revoke", key="revoke")
    assert revise(service, decision, corrected, operation="revoke", key="revoke") == revoked
    props = service.container.get("graph_store").get_node(NodeLabel.ASSET, "device").props
    assert props["human_confirmation"] is None and props["needs_human_review"] is True
    assert props["confirmed_asset_type"] is None and props["human_review_head"] == revoked
    with pytest.raises(ConflictError, match="already revoked"):
        revise(service, decision, revoked, operation="revoke", key="twice")
    restored = revise(service, decision, revoked, key="restore")
    # Replaying both initial confirmation and a superseded event must resolve the current head.
    confirm(service, decision)
    revise(service, decision, corrected, operation="revoke", key="revoke")
    props = service.container.get("graph_store").get_node(NodeLabel.ASSET, "device").props
    assert props["human_confirmation"] == restored and props["needs_human_review"] is False
    history = service.history("device")["decisions"][0]
    assert history["result"] == decision["result"]
    assert history["confirmation_history"] == [original, corrected, revoked, restored]
    return restored


def test_revision_lifecycle_and_immutable_history(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    revision_contract(service, decision)


def test_concurrent_correction_and_revocation_only_one_wins(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    original = confirm(service, decision)
    def attempt(operation):
        try:
            return revise(IdentificationService(container), decision, original, operation=operation, key=operation)
        except ConflictError:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, ["correct", "revoke"]))
    assert len([item for item in outcomes if item]) == 1
    assert len(service.history("device")["decisions"][0]["confirmation_history"]) == 2


def test_revision_retry_recovery_and_new_identification_protection(tmp_path, monkeypatch):
    from campus_aegis.platform.container import build_container
    container, settings = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    original = confirm(service, decision)
    def fail(_):
        raise RuntimeError("graph unavailable")
    with monkeypatch.context() as patch:
        patch.setattr(container.get("graph_store"), "upsert_node", fail)
        with pytest.raises(GraphStoreError):
            revise(service, decision, original, operation="revoke")
    fresh = IdentificationService(build_container(settings))
    assert fresh.reconcile()["processed"] == 1
    revoked = revise(fresh, decision, original, operation="revoke")
    newer = fresh.identify("device", Observation(sessions=[{"dst_port": 65002}]), ["new-source"])
    with pytest.raises(ConflictError, match="newer"):
        revise(fresh, decision, revoked, key="stale-new")
    revise(fresh, decision, original, operation="revoke")
    props = fresh.container.get("graph_store").get_node(NodeLabel.ASSET, "device").props
    assert props["identification_id"] == newer["id"] and props["human_review_head"] is None


def test_upgrade_preserves_original_confirmation_and_supports_revision(tmp_path):
    import json

    from campus_aegis.fingerprint.identification import IDENTIFICATION_MIGRATIONS
    from campus_aegis.platform.database import connect, migrate
    container, settings = setup_container(tmp_path)
    path = settings.fingerprint.identification_store_path
    migrate(path, "identification", IDENTIFICATION_MIGRATIONS[:3])
    # Exercise migration from the previously shipped schema, with an existing annotation.
    with connect(path) as db:
        db.execute("INSERT INTO decisions VALUES (?,?,?,?)", ("legacy", "device", "2026-01-01", json.dumps({"id": "legacy", "device_uuid": "device"})))
        db.execute("INSERT INTO identification_reviews VALUES (?,?,?,?)", ("review-legacy", "legacy", "device", json.dumps({"id": "review-legacy", "asset_type": "dc_server"})))
    service = IdentificationService(container)
    history = service.history("device")["decisions"][0]
    assert history["human_confirmation"] == {"id": "review-legacy", "asset_type": "dc_server"}
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM identification_review_events").fetchone()[0] == 0


def test_revision_browser_csrf_and_permissions(tmp_path):
    import hashlib

    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app
    from campus_aegis.api.sessions import SessionStore
    container, settings = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    original = confirm(service, decision)
    settings.api.auth_mode = "token"
    settings.api.session_cookie_secure = False
    settings.api.session_database_path = str(tmp_path / "sessions.sqlite3")
    settings.api.token_principals = {hashlib.sha256(b"denied-secret").hexdigest(): "sentinel"}
    SessionStore(settings).create_user("review-operator", "test-password-only-123", "scout")
    url = f"/api/v1/assets/device/identifications/{decision['id']}/confirmation/revisions"
    body = {"operation": "revoke", "expected_review_id": original["id"], "reason": "Evidence invalidated", "evidence_ids": ["correction-record"]}
    with TestClient(create_app(settings=settings, container=container)) as client:
        headers = {"Idempotency-Key": "revoke"}
        assert client.post(url, json=body, headers=headers).status_code == 401
        assert client.post(url, json=body, headers={**headers, "Authorization": "Bearer denied-secret"}).status_code == 403
        login = client.post("/api/v1/auth/login", json={"username": "review-operator", "password": "test-password-only-123"}).json()
        assert client.post(url, json=body, headers=headers).status_code == 403
        headers["x-csrf-token"] = login["csrf"]
        assert client.post(url, json=body, headers={**headers, "Origin": "https://untrusted.invalid"}).status_code == 403
        assert client.post(url, json={**body, "evidence_ids": [" "]}, headers=headers).status_code == 422
        response = client.post(url, json=body, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["actor"] == "review-operator"


def test_confirmation_preserves_model_and_new_prediction_requires_review(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    observation = Observation(sessions=[{"dst_port": 65001}])
    first = service.identify("device", observation, ["source"], idempotency_key="first")
    review = confirm(service, first)
    assert confirm(service, first) == review
    service.identify("device", observation, ["source"], idempotency_key="first")
    props = container.get("graph_store").get_node(NodeLabel.ASSET, "device").props
    assert props["confirmed_asset_type"] == "security_camera"
    assert props["asset_type"] == first["result"]["asset_type"]
    assert props["identification_confidence"] == first["result"]["confidence"]
    assert props["needs_human_review"] is False
    with pytest.raises(ConflictError):
        confirm(service, first, key="different")
    second = service.identify("device", observation, ["source"], idempotency_key="second")
    confirm(service, first)  # A successful retry cannot roll back the newer projection.
    props = container.get("graph_store").get_node(NodeLabel.ASSET, "device").props
    assert props["identification_id"] == second["id"]
    assert props["human_confirmation"] is None and props["needs_human_review"] is True
    history = service.history("device")["decisions"]
    original = next(item for item in history if item["id"] == first["id"])
    assert original["result"] == first["result"] and original["human_confirmation"] == review


def test_stale_confirmation_and_concurrent_finalization(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    observation = Observation(sessions=[{"dst_port": 65001}])
    first = service.identify("device", observation, ["source"])
    second = service.identify("device", observation, ["source"])
    with pytest.raises(ConflictError, match="newer"):
        confirm(service, first)
    def attempt(index):
        try:
            return confirm(IdentificationService(container), second, key=str(index))["id"]
        except ConflictError:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(attempt, range(4)))
    assert len([item for item in results if item]) == 1


def test_confirmation_recovers_after_graph_failure(tmp_path, monkeypatch):
    container, settings = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    store = container.get("graph_store")
    def fail(_):
        raise RuntimeError("graph unavailable")
    with monkeypatch.context() as patch:
        patch.setattr(store, "upsert_node", fail)
        with pytest.raises(GraphStoreError):
            confirm(service, decision)
    from campus_aegis.platform.container import build_container
    recovered = IdentificationService(build_container(settings))
    assert recovered.reconcile()["processed"] == 1
    assert confirm(recovered, decision)["actor"] == "operator"
    assert store.get_node(NodeLabel.ASSET, "device").props["confirmed_asset_type"] == "security_camera"


def test_api_confirmation_requires_identity_and_rejects_spoofed_actor(tmp_path):
    import hashlib

    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app
    container, settings = setup_container(tmp_path)
    decision = IdentificationService(container).identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    url = f"/api/v1/assets/device/identifications/{decision['id']}/confirmation"
    body = {"asset_type": "security_camera", "reason": "inventory checked", "evidence_ids": ["record"]}
    with TestClient(create_app(settings=settings, container=container)) as client:
        assert client.post(url, json=body, headers={"Idempotency-Key": "review"}).status_code == 403
    settings.api.auth_mode = "token"
    settings.api.token_principals = {hashlib.sha256(b"test-secret").hexdigest(): "scout"}
    with TestClient(create_app(settings=settings, container=container)) as client:
        headers = {"Authorization": "Bearer test-secret", "Idempotency-Key": "review", "x-agent-role": "forged"}
        assert client.post(url, json={**body, "actor": "forged"}, headers=headers).status_code == 422
        assert client.post(url, json={**body, "evidence_ids": [" "]}, headers=headers).status_code == 422
        response = client.post(url, json=body, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["actor"] == "scout"
        revision_url = url + "/revisions"
        revision = {**body, "operation": "revoke", "asset_type": None, "expected_review_id": response.json()["id"]}
        assert client.post(revision_url, json={**revision, "actor": "forged"}, headers=headers).status_code == 422
        assert client.post(revision_url, json={**revision, "asset_type": "dc_server"}, headers=headers).status_code == 422
        assert client.post(revision_url, json={**revision, "operation": "correct"}, headers=headers).status_code == 422
        revised = client.post(revision_url, json=revision, headers=headers)
        assert revised.status_code == 200, revised.text
        assert revised.json()["actor"] == "scout" and revised.json()["operation"] == "revoke"


def test_export_confirmations_records_model_vs_human(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    original = confirm(service, decision, key="export-review", actor="annotator-1")
    revise(service, decision, original, operation="correct", key="export-correct")

    records = service.export_confirmations()
    assert len(records) == 1
    record = records[0]
    assert record["device_uuid"] == "device" and record["decision_id"] == decision["id"]
    assert record["confirmed_asset_type"] == AssetType.DC_SERVER.value  # revise 更正为 DC_SERVER
    assert record["operation"] == "correct" and record["actor"] == "reviewer"
    assert record["model_asset_type"] == decision["result"]["asset_type"]
    assert record["revision_count"] == 1


def test_export_marks_revoked_confirmation_null(tmp_path):
    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65002}]), ["source"])
    original = confirm(service, decision, key="revoke-review", actor="annotator")
    revise(service, decision, original, operation="revoke", key="revoke-event")

    records = service.export_confirmations()
    assert len(records) == 1
    assert records[0]["confirmed_asset_type"] is None and records[0]["operation"] == "revoke"


def test_export_api_requires_identity_and_serves_csv(tmp_path):
    import hashlib

    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app

    container, _ = setup_container(tmp_path)
    service = IdentificationService(container)
    decision = service.identify("device", Observation(sessions=[{"dst_port": 65003}]), ["source"])
    confirm(service, decision, key="api-review", actor="auditor-1")

    with TestClient(create_app(container=container)) as client:
        # 本地档（auth_mode=disabled）没有主体 → 导出拒绝，防止匿名读取标注
        denied = client.get("/api/v1/assets/identifications/export")
        assert denied.status_code == 403

    # 真实 Bearer 认证：auditor 角色策略允许读取标注导出
    settings = container.settings
    settings.api.auth_mode = "token"
    settings.api.token_principals = {hashlib.sha256(b"export-token").hexdigest(): "auditor"}
    headers = {"Authorization": "Bearer export-token"}
    with TestClient(create_app(container=container)) as client:
        csv_res = client.get("/api/v1/assets/identifications/export?format=csv", headers=headers)
        assert csv_res.status_code == 200
        assert csv_res.headers["content-type"].startswith("text/csv")
        lines = csv_res.text.strip().splitlines()
        assert lines[0].startswith("device_uuid,decision_id,confirmed_asset_type")
        assert len(lines) == 2 and "device" in lines[1]

        json_res = client.get("/api/v1/assets/identifications/export", headers=headers)
        assert json_res.status_code == 200
        body = json_res.json()
        assert body["count"] == 1 and body["records"][0]["device_uuid"] == "device"
