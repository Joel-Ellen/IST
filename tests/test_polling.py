"""轮询编排：拉取 → 解析 → 发布 → 全部成功后推进游标（at-least-once，§4.6）。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from campus_aegis.core.errors import AdapterError, NotImplementedCapabilityError
from campus_aegis.core.events import EventType
from campus_aegis.ingestion.base import PollingRunner, RawRecord, SourceAdapter
from campus_aegis.ingestion.cursors import Cursor, CursorStore

UTC = timezone.utc


def ts(seconds: int) -> str:
    return (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat()


class FakePollingAdapter(SourceAdapter):
    """supports_polling 测试替身：fetch_batch 可编程。"""

    supports_polling = True
    name = "fake_poll"
    cursor_system = "fake_poll"
    design_ref = "test"

    def __init__(self, batches, **kwargs):
        super().__init__(**kwargs)
        self.batches = list(batches)
        self.calls: list[Cursor | None] = []

    def fetch_batch(self, cursor, limit):
        self.calls.append(cursor)
        if not self.batches:
            return [], None
        records, next_cursor = self.batches.pop(0)
        return records, next_cursor

    def parse(self, record: RawRecord):
        return [self.make_event(record, event_type=EventType.ASSET_UPSERT, key=record.payload.get("id"))]


def make_store(tmp_path):
    return CursorStore(tmp_path / "cursors.sqlite3")


def test_runner_advances_cursor_only_after_success(tmp_path):
    store = make_store(tmp_path)
    next_cursor = Cursor(source="fake_poll", system="fake_poll", kind="timestamp", value=ts(100))
    adapter = FakePollingAdapter([([{"id": "a", "updated_at": ts(100)}], next_cursor)])
    runner = PollingRunner(adapter, store)

    summary = runner.run_once()
    assert summary["records"] == 1 and summary["events"] == 1 and summary["cursor_advanced"] is True
    assert runner.cursor().value == ts(100)


def test_failed_parse_does_not_advance_cursor_and_replays_window(tmp_path):
    store = make_store(tmp_path)
    next_cursor = Cursor(source="fake_poll", system="fake_poll", kind="timestamp", value=ts(100))
    adapter = FakePollingAdapter([([{"id": "a"}], next_cursor)])

    original_parse = adapter.parse

    def exploding_parse(record):
        raise AdapterError("parse boom")

    adapter.parse = exploding_parse  # type: ignore[method-assign]
    runner = PollingRunner(adapter, store)
    with pytest.raises(AdapterError, match="解析失败"):
        runner.run_once()
    assert runner.cursor() is None  # 游标未推进

    adapter.parse = original_parse  # 恢复绑定方法后重拉同一窗口
    adapter.batches.append(([{"id": "a"}], next_cursor))
    summary = runner.run_once()
    assert summary["cursor_advanced"] is True


def test_empty_batch_keeps_cursor(tmp_path):
    store = make_store(tmp_path)
    adapter = FakePollingAdapter([([], None)])
    runner = PollingRunner(adapter, store)
    summary = runner.run_once()
    assert summary["records"] == 0 and runner.cursor() is None


def test_reset_cursor_allows_replay(tmp_path):
    store = make_store(tmp_path)
    next_cursor = Cursor(source="fake_poll", system="fake_poll", kind="timestamp", value=ts(50))
    adapter = FakePollingAdapter([([{"id": "a"}], next_cursor)])
    runner = PollingRunner(adapter, store)
    assert runner.run_once()["cursor_advanced"] is True
    runner.reset_cursor()
    assert runner.cursor() is None


def test_poll_without_polling_capability_raises(tmp_path):
    class ParseOnly(SourceAdapter):
        name = "parse_only"

        def parse(self, record):
            return []

    adapter = ParseOnly()
    with pytest.raises(NotImplementedCapabilityError):
        list(adapter.poll())


def test_poll_passes_cursor_and_stashes_pending(tmp_path):
    next_cursor = Cursor(source="fake_poll", system="fake_poll", kind="timestamp", value=ts(10))
    adapter = FakePollingAdapter([([{"id": "a"}], next_cursor)])
    records = list(adapter.poll(cursor=None, limit=5))
    assert len(records) == 1 and records[0].source == "fake_poll"
    assert adapter.pending_cursor() is not None
    assert adapter.calls == [None]  # 游标以参数传入


def test_breaker_open_blocks_poll(tmp_path):
    adapter = FakePollingAdapter([([], None)])
    for _ in range(5):
        adapter.breaker.record_failure()
    with pytest.raises(AdapterError, match="熔断器"):
        list(adapter.poll())


def test_fetch_batch_must_return_lists(tmp_path):
    adapter = FakePollingAdapter([({}, None)])  # 非法返回：dict 而非 list
    with pytest.raises(AdapterError, match="list"):
        list(adapter.poll())


def test_runner_requires_polling_capability(tmp_path):
    class ParseOnly(SourceAdapter):
        name = "x"

        def parse(self, record):
            return []

    with pytest.raises(ValueError, match="supports_polling"):
        PollingRunner(ParseOnly(), make_store(tmp_path))
