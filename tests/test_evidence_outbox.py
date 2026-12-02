"""Evidence/outbox atomicity, crash recovery, fencing, retries and payload integrity."""
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from campus_aegis.core.errors import ConflictError, EventBusError
from campus_aegis.core.events import EventBusTopic, EventType, make_event
from campus_aegis.evidence.store import EvidenceStore
from campus_aegis.platform.database import connect


def enqueue(store, event=None):
    event = event or make_event(EventBusTopic.RAW_INGEST, EventType.PASSIVE_FLOW,
                               {"email": "qa@example.org", "protocol": "tcp"}, source="test-source")
    record = store.register(source=event.source, source_record_id=event.event_id, evidence_id=event.event_id,
        payload=event.payload, captured_at=event.occurred_at, actor="test-ingestion", outbound_event=event)
    return record, event


def outbox_contract(store):
    record, event = enqueue(store)
    assert enqueue(store, event)[0] == record
    assert store.deliveries()["states"] == {"pending": 1}
    now = time.time()
    def claim(_):
        return store.claim_delivery(lease_s=1, max_attempts=3, now=now)
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = [item for item in pool.map(claim, range(4)) if item]
    assert len(claims) == 1
    old_row, old_token = claims[0]
    recovered, token = store.claim_delivery(lease_s=1, max_attempts=3, now=now+2)
    assert recovered["id"] == old_row["id"]
    assert store.finish_delivery(event.event_id, old_token) is False
    assert store.finish_delivery(event.event_id, token) is True
    assert store.deliveries()["states"] == {"sent": 1}
    assert store.claim_delivery(lease_s=1, max_attempts=3, now=now+10) is None
    with pytest.raises(ConflictError):
        store.retry_delivery(event.event_id)


def test_concurrent_claim_recovery_and_fencing(container):
    outbox_contract(container.get("evidence_store"))


def test_evidence_is_rolled_back_if_envelope_conflicts(container):
    store = container.get("evidence_store")
    record, event = enqueue(store)
    changed = event.model_copy(deep=True, update={"key": "changed-key"})
    with pytest.raises(ConflictError, match="envelope"):
        enqueue(store, changed)
    assert store.deliveries()["count"] == 1
    assert store.list(role="scout", purpose="audit")["count"] == 1


def test_outbox_insert_failure_rolls_back_evidence(container, monkeypatch):
    store = container.get("evidence_store")
    def fail(*args):
        raise RuntimeError("outbox write failed")
    monkeypatch.setattr(store, "_enqueue", fail)
    with pytest.raises(RuntimeError):
        enqueue(store)
    assert store.list(role="scout", purpose="audit")["count"] == 0


def test_failed_bus_retains_event_and_restart_recovers_exact_saved_payload(container, monkeypatch):
    pipeline = container.get("ingest_pipeline")
    bus = container.get("event_bus")
    store = container.get("evidence_store")
    container.settings.evidence.delivery_retry_delay_s = 0
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    source = {"id_orig_h": "10.1.2.3", "id_resp_h": "10.1.2.4", "proto": "tcp"}
    def fail(*args):
        raise RuntimeError("broker down; confidential body")
    with monkeypatch.context() as patch:
        patch.setattr(bus, "publish", fail)
        with pytest.raises(EventBusError) as caught:
            pipeline.ingest(adapter, [adapter.receive(source)])
        assert "confidential" not in str(caught.value)
    assert store.deliveries()["states"] == {"pending": 1}
    assert pipeline.ingest(adapter, [adapter.receive(source)]) == []  # Committed item must not be discarded/replaced.
    reopened = EvidenceStore(container)
    assert reopened.deliver_one(bus)
    assert reopened.deliveries()["states"] == {"sent": 1}
    event = bus.history()[-1]
    record = store.get(event.event_id, actor="reader", role="scout", purpose="audit")
    assert event.payload == record["payload"] and event.headers["evidence_sha256"] == record["sha256"]
    assert event.taint == "untrusted"


def test_dead_letter_retry_and_integrity_failure(container, monkeypatch):
    store = container.get("evidence_store")
    bus = container.get("event_bus")
    container.settings.evidence.delivery_max_attempts = 1
    record, _ = enqueue(store)
    def fail(*args):
        raise RuntimeError("broker down")
    with monkeypatch.context() as patch:
        patch.setattr(bus, "publish", fail)
        store.deliver_one(bus)
    assert store.deliveries()["states"] == {"dead": 1}
    store.retry_delivery(record["id"])
    with connect(store.target) as db:
        db.execute("UPDATE evidence_outbox SET event='{}' WHERE id=?", (record["id"],))
    assert store.deliver_one(bus)
    assert store.deliveries()["deliveries"][0]["last_error"] == "integrity_failed"
    assert not bus.history()


def test_independent_worker_never_acknowledges_into_unconsumed_memory_bus(container):
    from campus_aegis.worker import deliver_once
    store = container.get("evidence_store")
    enqueue(store)
    assert deliver_once(container) is False
    assert store.deliveries()["states"] == {"pending": 1}
