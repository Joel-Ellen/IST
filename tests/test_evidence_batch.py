"""批量证据登记/投递：原子批、失败留 pending、管道批量路径与回退（§7.4）。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from campus_aegis.core.errors import ConflictError, EventBusError
from campus_aegis.core.events import EventType, make_event
from campus_aegis.ingestion.adapters.s01_mirror_traffic import MirrorTrafficAdapter
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.platform.database import connect

UTC = timezone.utc


def item(container, index: int, *, payload=None, event=None):
    event = event or make_event("aegis.raw.ingest", EventType.PASSIVE_FLOW,
                                {"src_ip": f"10.0.0.{index}"}, key=f"device-{index}")
    return {
        "source": "zeek", "source_record_id": f"batch-{index}", "evidence_id": event.event_id,
        "payload": payload or {"note": f"record {index}"},
        "captured_at": datetime(2026, 11, 18, tzinfo=UTC), "actor": "collector",
        "outbound_event": event,
    }


def test_register_many_is_atomic(container):
    store = container.get("evidence_store")
    first = item(container, 1)
    second = item(container, 2)
    records = store.register_many([first, second])
    assert len(records) == 2 and all(r["integrity_verified"] for r in records)
    assert store.deliveries()["states"].get("pending") == 2

    # 同一 source/source_record_id 但内容不同 → 整批回滚，第三条不会写入
    conflict = item(container, 1, payload={"note": "different content"})
    third = item(container, 3)
    with pytest.raises(ConflictError):
        store.register_many([conflict, third])
    with connect(store.target) as db:
        count = db.execute("SELECT COUNT(*) FROM evidence_records").fetchone()[0]
    assert count == 2  # 第三条未写入（原子批）


def test_deliver_many_marks_sent_and_returns_receipts(container):
    store = container.get("evidence_store")
    seen: list[str] = []

    class Bus:
        def publish(self, event):
            seen.append(event.event_id)

    records = store.register_many([item(container, 10), item(container, 11)])
    receipts = store.deliver_many(Bus(), [r["id"] for r in records])
    assert sorted(seen) == sorted(r["id"] for r in records)
    assert all(receipt[1] == "sent" and receipt[0] is not None for receipt in receipts.values())
    assert store.deliveries()["states"].get("sent") == 2


def test_deliver_many_failure_keeps_pending_and_raises(container):
    store = container.get("evidence_store")
    records = store.register_many([item(container, 20), item(container, 21)])

    # 退避置 0：失败行立即可重试（生产默认指数退避，需等待或调度器驱动）
    container.settings.evidence.delivery_retry_delay_s = 0

    class ExplodingBus:
        def publish(self, event):
            if event.event_id == records[0]["id"]:
                raise RuntimeError("bus offline")

    with pytest.raises(EventBusError, match="delivery pending"):
        store.deliver_many(ExplodingBus(), [r["id"] for r in records], raise_on_error=True)
    states = store.deliveries()
    # 逐事件结果：失败者保留 pending 待重试，成功者已标 sent
    assert states["states"].get("pending") == 1 and states["states"].get("sent") == 1

    # 重试只投递仍 pending 的那条
    class Bus:
        def publish(self, event):
            pass

    receipts = store.deliver_many(Bus(), [r["id"] for r in records])
    assert all(receipt[1] == "sent" for receipt in receipts.values())
    assert store.deliveries()["states"].get("sent") == 2


def test_pipeline_batch_path_publishes_all(container):
    pipeline = container.get("ingest_pipeline")
    store = container.get("evidence_store")
    adapter = MirrorTrafficAdapter(config={})
    batch = [
        RawRecord(source="bench", payload={
            "src_ip": f"10.1.0.{i}", "dst_ip": "10.1.0.1", "dst_port": 443,
            "proto": "tcp", "ts": 1763500000.0 + i, "orig_bytes": 100 + i, "resp_bytes": 200,
        })
        for i in range(5)
    ]
    events = pipeline.ingest(adapter, batch)
    assert len(events) == 5
    assert pipeline.stats()["events"] == 5 and pipeline.stats()["records"] == 5
    assert store.deliveries()["states"].get("sent") == 5


def test_pipeline_falls_back_to_sequential_on_batch_failure(container, monkeypatch):
    pipeline = container.get("ingest_pipeline")
    adapter = MirrorTrafficAdapter(config={})
    real_register_many = pipeline.evidence.register_many

    def broken_register_many(items):
        raise ConflictError("simulated batch conflict")

    monkeypatch.setattr(pipeline.evidence, "register_many", broken_register_many)
    batch = [
        RawRecord(source="bench", payload={
            "src_ip": f"10.2.0.{i}", "dst_ip": "10.2.0.1", "dst_port": 443,
            "proto": "tcp", "ts": 1763600000.0 + i, "orig_bytes": 50, "resp_bytes": 60,
        })
        for i in range(3)
    ]
    events = pipeline.ingest(adapter, batch)
    assert len(events) == 3  # 逐条路径完成，无事件丢失
    monkeypatch.setattr(pipeline.evidence, "register_many", real_register_many)


def test_batch_can_be_disabled(container):
    container.settings.ingestion.batch_evidence = False
    pipeline = container.get("ingest_pipeline")
    adapter = MirrorTrafficAdapter(config={})
    calls = []
    original = pipeline.evidence.register
    pipeline.evidence.register = lambda **kw: calls.append(kw) or original(**kw)
    events = pipeline.ingest(adapter, [
        RawRecord(source="bench", payload={"src_ip": f"10.3.0.{i}", "dst_ip": "10.3.0.1",
                                          "dst_port": 443, "proto": "tcp", "ts": 1763700000.0 + i})
        for i in range(3)
    ])
    assert len(events) == 3 and len(calls) == 3  # 逐条登记


def test_batch_chunks_respect_configured_limit(container):
    adapter = MirrorTrafficAdapter(config={})
    container.settings.ingestion.evidence_batch_size = 2
    pipeline = container.get("ingest_pipeline")
    calls: list[int] = []
    original = pipeline.evidence.register_many
    pipeline.evidence.register_many = lambda items: calls.append(len(items)) or original(items)
    events = pipeline.ingest(adapter, [
        RawRecord(source="bench", payload={"src_ip": f"10.4.0.{i}", "dst_ip": "10.4.0.1",
                                          "dst_port": 443, "proto": "tcp", "ts": 1763800000.0 + i})
        for i in range(5)
    ])
    assert len(events) == 5
    assert calls == [2, 2, 1]  # 超出上限按块提交
