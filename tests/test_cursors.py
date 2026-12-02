"""增量游标存储：持久化、单调推进、类型校验与重放放行（§4.6）。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from campus_aegis.core.errors import ConflictError, ValidationError
from campus_aegis.ingestion.cursors import Cursor, CursorStore

UTC = timezone.utc


def ts(seconds: int) -> str:
    return (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat()


def cursor(store: CursorStore, value: str, kind: str = "timestamp") -> Cursor:
    return Cursor(source="s12_cmdb_intel", system="netbox", kind=kind, value=value)  # type: ignore[arg-type]


def test_save_load_roundtrip_and_list(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.load("a", "b") is None
    assert store.save(cursor(store, ts(10))) is True
    loaded = store.load("s12_cmdb_intel", "netbox")
    assert loaded is not None and loaded.value == ts(10) and loaded.kind == "timestamp"
    assert store.count() == 1 and len(store.list()) == 1
    # 重启后持久化仍在
    reopened = CursorStore(tmp_path / "cursors.sqlite3")
    assert reopened.load("s12_cmdb_intel", "netbox") is not None


def test_timestamp_cursor_only_advances_forward(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, ts(100))) is True
    assert store.save(cursor(store, ts(50))) is False  # 回退被拒且不落盘
    assert store.load("s12_cmdb_intel", "netbox").value == ts(100)
    assert store.save(cursor(store, ts(200))) is True


def test_regression_requires_explicit_allowance(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, ts(100))) is True
    assert store.save(cursor(store, ts(50)), allow_regression=True) is True
    assert store.load("s12_cmdb_intel", "netbox").value == ts(50)


def test_sequence_cursor_numeric_forward_only(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, "10", kind="sequence")) is True
    assert store.save(cursor(store, "9", kind="sequence")) is False
    assert store.save(cursor(store, "11", kind="sequence")) is True
    with pytest.raises(ValidationError, match="十进制"):
        store.save(cursor(store, "abc", kind="sequence"))


def test_opaque_cursor_advances_on_value_change(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, "token-A", kind="opaque")) is True
    assert store.save(cursor(store, "token-A", kind="opaque")) is False
    assert store.save(cursor(store, "token-B", kind="opaque")) is True


def test_kind_mismatch_is_conflict(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, ts(10))) is True
    with pytest.raises(ConflictError, match="类型不一致"):
        store.save(cursor(store, "42", kind="sequence"))


def test_timestamp_requires_timezone(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    with pytest.raises(ValidationError, match="时区"):
        store.save(Cursor(source="x", system="y", kind="timestamp", value="2026-01-01T00:00:00"))


def test_delete_and_empty_values_rejected(tmp_path):
    store = CursorStore(tmp_path / "cursors.sqlite3")
    assert store.save(cursor(store, ts(1))) is True
    assert store.delete("s12_cmdb_intel", "netbox") is True
    assert store.delete("s12_cmdb_intel", "netbox") is False
    with pytest.raises(ValidationError, match="非空"):
        store.save(Cursor(source="x", system="y", kind="opaque", value=""))
