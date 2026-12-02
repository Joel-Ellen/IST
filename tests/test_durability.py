"""崩溃续跑与零丢包落盘：SQLite 检查点 + 磁盘环形缓冲（§6.2 / §5.9）。"""

from __future__ import annotations

import json

import pytest

from campus_aegis.agents.orchestration.checkpointer import (
    Checkpoint,
    InMemoryCheckpointer,
    SqliteCheckpointer,
    build_checkpointer,
)
from campus_aegis.compliance.audit.ring_buffer import DiskRingBuffer
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConflictError, ValidationError


def sqlite_settings(tmp_path):
    settings = load_settings()
    settings.agents.checkpoint_database_path = str(tmp_path / "checkpoints.sqlite3")
    return settings


def cp(seq: int, *, task="T-1", state="running", payload=None) -> Checkpoint:
    return Checkpoint(checkpoint_id=f"cp-{seq}", task_id=task, state=state, step_index=seq,
                      payload=payload if payload is not None else {"step": seq})


def test_sqlite_checkpoints_survive_restart(tmp_path):
    settings = sqlite_settings(tmp_path)
    first = SqliteCheckpointer(settings)
    first.save(cp(0))
    first.save(cp(1, state="succeeded"))

    reopened = SqliteCheckpointer(settings)  # 模拟进程重启
    latest = reopened.latest("T-1")
    assert latest is not None and latest.state == "succeeded" and latest.step_index == 1
    assert [c.state for c in reopened.history("T-1")] == ["running", "succeeded"]
    assert reopened.latest("missing") is None
    resumable = reopened.resumable_tasks()
    assert resumable[0]["task_id"] == "T-1" and resumable[0]["step_index"] == 1


def test_sqlite_checkpoint_conflict_and_finite_payload(tmp_path):
    settings = sqlite_settings(tmp_path)
    store = SqliteCheckpointer(settings)
    store.save(cp(0, payload={"a": 1}))
    store.save(cp(0, payload={"a": 1}))  # 同内容重复保存幂等
    with pytest.raises(ConflictError, match="different payload"):
        store.save(cp(0, payload={"a": 2}))
    with pytest.raises(ValidationError, match="finite"):
        store.save(cp(9, payload={"nan": float("nan")}))


def test_build_checkpointer_selects_sqlite(tmp_path):
    settings = sqlite_settings(tmp_path)
    settings.agents.checkpointer_backend = "sqlite"
    store = build_checkpointer(settings)
    assert isinstance(store, SqliteCheckpointer)
    store.save(cp(0))
    assert store.latest("T-1") is not None
    settings.agents.checkpointer_backend = "memory"
    assert isinstance(build_checkpointer(settings), InMemoryCheckpointer)


def test_ring_buffer_survives_restart_and_drains_in_order(tmp_path):
    settings = load_settings()
    settings.compliance.ring_buffer_dir = tmp_path / "ring"
    writer = DiskRingBuffer(settings, segment_bytes=256)
    for i in range(20):
        writer.write({"seq": i, "payload": "x" * 30})
    assert writer.stats()["buffered"] == 20 and writer.stats()["segments"] > 1

    reader = DiskRingBuffer(settings, segment_bytes=256)  # 重启恢复
    assert reader.stats()["buffered"] == 20
    first = reader.drain(limit=8)
    assert [item["seq"] for item in first] == list(range(8))
    rest = reader.drain(limit=100)
    assert [item["seq"] for item in rest] == list(range(8, 20))
    assert reader.stats()["buffered"] == 0
    # 游标持久化：再次重启不重复消费
    again = DiskRingBuffer(settings, segment_bytes=256)
    assert again.drain(limit=100) == []


def test_ring_buffer_capacity_overwrites_oldest_and_counts_drops(tmp_path):
    settings = load_settings()
    settings.compliance.ring_buffer_max_mb = 1
    settings.compliance.ring_buffer_dir = tmp_path / "ring-small"
    rb = DiskRingBuffer(settings, segment_bytes=64 * 1024, sync_each_write=False)
    for i in range(40000):
        rb.write({"seq": i, "pad": "y" * 40})
    stats = rb.stats()
    assert stats["bytes"] <= stats["max_bytes"]
    assert stats["dropped"] > 0
    remaining = rb.drain(limit=10_000_000)
    assert len(remaining) == stats["buffered"]
    assert remaining[0]["seq"] == stats["dropped"]  # 最旧记录被环形覆盖


def test_ring_buffer_rejects_invalid_records(tmp_path):
    settings = load_settings()
    settings.compliance.ring_buffer_dir = tmp_path / "ring-invalid"
    rb = DiskRingBuffer(settings)
    with pytest.raises(ValidationError, match="JSON 对象"):
        rb.write(["not", "a", "dict"])  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="有限"):
        rb.write({"nan": float("inf")})


def test_ring_buffer_corrupt_line_is_skipped(tmp_path):
    settings = load_settings()
    settings.compliance.ring_buffer_dir = tmp_path / "ring-corrupt"
    rb = DiskRingBuffer(settings)
    rb.write({"seq": 1})
    segment = next(iter(sorted((tmp_path / "ring-corrupt").glob("segment-*.jsonl"))))
    with segment.open("a", encoding="utf-8") as fh:
        fh.write("{broken-json\n")
    rb.write({"seq": 2})
    items = DiskRingBuffer(settings).drain(limit=10)
    assert [item["seq"] for item in items] == [1, 2]
    cursor = json.loads((tmp_path / "ring-corrupt" / "cursor.json").read_text(encoding="utf-8"))
    assert cursor["consumed"] >= 2
