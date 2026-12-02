"""Authenticated evidence lifecycle, no client-asserted identity or restricted disclosure."""
import hashlib

import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.core.config import load_settings
from campus_aegis.platform.container import build_container


@pytest.fixture
def evidence_api(tmp_path):
    settings = load_settings()
    settings.api.auth_mode = "token"
    settings.evidence.database_path = str(tmp_path / "evidence.sqlite3")
    settings.api.token_principals = {hashlib.sha256(f"{role}-only-test".encode()).hexdigest(): role for role in ("scout", "auditor", "sentinel")}
    with TestClient(create_app(container=build_container(settings))) as client:
        yield client


def headers(role="scout"):
    return {"Authorization": f"Bearer {role}-only-test", "x-agent-role": "forged"}


BODY = {"source": "inventory", "source_record_id": "record-1", "captured_at": "2026-01-01T00:00:00Z", "payload": {"email": "operator@example.org"}}


def test_registration_resolution_and_role_limits(evidence_api):
    client = evidence_api
    assert client.post("/api/v1/evidence", json=BODY).status_code == 401
    assert client.post("/api/v1/evidence", json=BODY, headers=headers("sentinel")).status_code == 403
    assert client.post("/api/v1/evidence", json={**BODY, "actor": "forged"}, headers=headers()).status_code == 422
    response = client.post("/api/v1/evidence", json=BODY, headers=headers())
    assert response.status_code == 200, response.text
    record = response.json()
    assert record["registered_by"] == "scout" and "operator@example.org" not in response.text
    assert client.post("/api/v1/evidence", json=BODY, headers=headers()).json() == record
    assert client.post("/api/v1/evidence", json={**BODY, "payload": {"different": True}}, headers=headers()).status_code == 409
    url = f"/api/v1/evidence/{record['id']}"
    assert client.get(url, headers=headers()).status_code == 422
    assert client.get(url, params={"purpose": "unknown"}, headers=headers()).status_code == 422
    assert client.get(url, params={"purpose": "incident_investigation"}, headers=headers("sentinel")).json() == record
    resolved = client.post("/api/v1/evidence/resolve", json={"ids": [record["id"], "external-unregistered"], "purpose": "audit"}, headers=headers("sentinel"))
    assert resolved.status_code == 200, resolved.text
    assert [item["status"] for item in resolved.json()["references"]] == ["registered", "unavailable"]


def test_restricted_evidence_and_invalid_input(evidence_api):
    client = evidence_api
    body = {**BODY, "classification": "restricted"}
    assert client.post("/api/v1/evidence", json=body, headers=headers()).status_code == 403
    response = client.post("/api/v1/evidence", json=body, headers=headers("auditor"))
    assert response.status_code == 200, response.text
    record = response.json()
    assert client.get("/api/v1/evidence", params={"purpose": "audit"}, headers=headers()).json()["count"] == 0
    assert client.get("/api/v1/evidence", params={"purpose": "audit"}, headers=headers("auditor")).json()["count"] == 1
    url = f"/api/v1/evidence/{record['id']}"
    assert client.get(url, params={"purpose": "audit"}, headers=headers()).status_code == 403
    assert client.get(url, params={"purpose": "asset_identification"}, headers=headers("auditor")).status_code == 403
    assert client.get(url, params={"purpose": "audit"}, headers=headers("auditor")).status_code == 200
    result = client.post("/api/v1/evidence/resolve", json={"ids": [record["id"], "missing"], "purpose": "audit"}, headers=headers()).json()
    assert [item["status"] for item in result["references"]] == ["unavailable", "unavailable"]
    assert client.post("/api/v1/evidence", json={**BODY, "captured_at": "2026-01-01T00:00:00"}, headers=headers()).status_code == 422
    assert client.post("/api/v1/evidence", json={**BODY, "payload": {"large": "x" * 262144}}, headers=headers()).status_code == 422


def test_delivery_operations_are_auditor_only(evidence_api):
    from campus_aegis.core.events import EventBusTopic, EventType, make_event
    from campus_aegis.platform.database import connect
    client = evidence_api
    store = client.app.state.container.get("evidence_store")
    event = make_event(EventBusTopic.RAW_INGEST, EventType.PASSIVE_FLOW, {"protocol": "tcp"}, source="test-ingestion")
    store.register(source=event.source, source_record_id=event.event_id, payload=event.payload,
                   captured_at=event.occurred_at, actor="ingestion", evidence_id=event.event_id, outbound_event=event)
    assert client.get("/api/v1/evidence/deliveries", headers=headers()).status_code == 403
    listing = client.get("/api/v1/evidence/deliveries", headers=headers("auditor"))
    assert listing.status_code == 200, listing.text
    assert listing.json()["states"] == {"pending": 1}
    assert "event" not in listing.json()["deliveries"][0]
    url = f"/api/v1/evidence/deliveries/{event.event_id}/retry"
    assert client.post(url, headers=headers()).status_code == 403
    assert client.post(url, headers=headers("auditor")).status_code == 409
    with connect(store.target) as db:
        db.execute("UPDATE evidence_outbox SET state='dead' WHERE id=?", (event.event_id,))
    assert client.post(url, headers=headers("auditor")).status_code == 200
