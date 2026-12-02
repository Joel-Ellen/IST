"""Evidence persistence, masking, integrity, access scope and ingest linkage."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

from campus_aegis.core.errors import ConflictError, PermissionDeniedError, ValidationError
from campus_aegis.evidence.store import EvidenceStore
from campus_aegis.platform.database import connect


def register(store, **changes):
    values = dict(source="inventory", source_record_id="source-record-1", payload={"email": "operator@example.org", "nested": [{"phone": "13800138000"}]},
                  captured_at=datetime(2026, 1, 1, tzinfo=timezone.utc), actor="operator")
    return store.register(**{**values, **changes})


def evidence_contract(store):
    first = register(store)
    assert register(store) == first
    assert "operator@example.org" not in str(first) and "13800138000" not in str(first)
    assert first["taint"] == "untrusted" and first["integrity_verified"] is True
    with pytest.raises(ConflictError):
        register(store, payload={"changed": True})
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert {item["id"] for item in pool.map(lambda _: register(store), range(4))} == {first["id"]}
    got = store.get(first["id"], actor="reader", role="scout", purpose="asset_identification")
    assert got == first
    restricted = register(store, source_record_id="restricted", classification="restricted")
    assert store.list(role="scout", purpose="audit")["count"] == 1
    assert store.list(role="auditor", purpose="asset_identification")["count"] == 1
    assert store.list(role="auditor", purpose="audit")["count"] == 2
    with pytest.raises(PermissionDeniedError):
        store.get(restricted["id"], actor="reader", role="scout", purpose="audit")
    assert store.get(restricted["id"], actor="reader", role="auditor", purpose="audit")["id"] == restricted["id"]
    with connect(store.target) as db:
        db.execute("UPDATE evidence_records SET record=? WHERE id=?", ('{"tampered":true}', first["id"]))
    with pytest.raises(ConflictError, match="integrity"):
        store.get(first["id"], actor="reader", role="scout", purpose="asset_identification")


def test_evidence_contract(container):
    evidence_contract(container.get("evidence_store"))


def test_reopen_pagination_input_limits_and_audit(container):
    store = container.get("evidence_store")
    first = register(store)
    reopened = EvidenceStore(container)
    assert reopened.get(first["id"], actor="reader", role="scout", purpose="audit") == first
    assert container.get("audit_chain").records(category="pii_query")[-1].action == "evidence.read"
    for index in range(3):
        register(store, source_record_id=f"source-{index}")
    one = store.list(role="scout", purpose="asset_identification", limit=2)
    two = store.list(role="scout", purpose="asset_identification", limit=2, offset=2)
    assert one["count"] == two["count"] == 4
    assert {r["id"] for r in one["records"]}.isdisjoint({r["id"] for r in two["records"]})
    assert "payload" not in one["records"][0]
    with pytest.raises(ValidationError):
        register(store, source_record_id="bad-time", captured_at=datetime(2026, 1, 1))
    with pytest.raises(ValidationError):
        register(store, payload={"value": float("nan")})
    with pytest.raises(ValidationError):
        register(store, payload={"value": "a" * (store.max_bytes + 1)})
    with pytest.raises(PermissionDeniedError):
        store.get(first["id"], actor="reader", role="scout", purpose="unspecified")


def test_ingested_event_links_exact_saved_content(container):
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    events = container.get("ingest_pipeline").ingest(adapter, [adapter.receive({"id_orig_h": "10.1.2.3", "id_resp_h": "10.1.2.4", "proto": "tcp"})])
    assert len(events) == 1
    event = events[0]
    record = container.get("evidence_store").get(event.event_id, actor="reader", role="scout", purpose="asset_identification")
    assert event.headers["evidence_sha256"] == record["sha256"]
    assert record["payload"] == event.payload


def test_index_tampering_does_not_bypass_restricted_access(container):
    store = container.get("evidence_store")
    record = register(store, classification="restricted")
    with connect(store.target) as db:
        db.execute("UPDATE evidence_records SET classification='internal' WHERE id=?", (record["id"],))
    with pytest.raises(ConflictError, match="index integrity"):
        store.list(role="scout", purpose="audit")


def test_ingest_failure_does_not_poison_dedup(container, monkeypatch):
    pipeline = container.get("ingest_pipeline")
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    source = {"id_orig_h": "10.1.2.3", "id_resp_h": "10.1.2.4", "proto": "tcp"}
    def fail(*args, **kwargs):
        raise RuntimeError("dependency unavailable")
    with monkeypatch.context() as patch:
        patch.setattr(container.get("evidence_store"), "register", fail)
        with pytest.raises(RuntimeError):
            pipeline.ingest(adapter, [adapter.receive(source)])
    assert len(pipeline.ingest(adapter, [adapter.receive(source)])) == 1


def test_dedup_expires_even_with_fewer_than_10000_records(container, monkeypatch):
    from types import SimpleNamespace

    from campus_aegis.ingestion.governance import quality
    auditor = quality.QualityAuditor(dedup_window_s=1)
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    event = adapter.parse(adapter.receive({"id_orig_h": "10.1.2.3", "id_resp_h": "10.1.2.4", "proto": "tcp"}))[0]
    monkeypatch.setattr(quality, "time", SimpleNamespace(time=lambda: event.occurred_at.timestamp(), monotonic=lambda: 1))
    assert auditor.audit(event).accepted
    assert auditor.audit(event).duplicate
    monkeypatch.setattr(quality, "time", SimpleNamespace(time=lambda: event.occurred_at.timestamp(), monotonic=lambda: 3))
    verdict = auditor.audit(event)
    assert verdict.accepted and not verdict.duplicate
