"""aegis ingest file 真实接入链路（P1-1c：§4.4 #1 镜像流量 / §4.2 L2 / §5.2.2 锚定与时序边）。

fixture `tests/fixtures/zeek/conn.log.jsonl`：50 物理行 = 48 好行 + 2 坏行（第 31/45 行）；
10 个内网源 IP → 9 个设备（8 台 IP-only 降阶锚定 + 1 台显式 device_uuid 摄像头，
且该摄像头 10.20.3.11 → 10.20.3.12 IP 漂移，验证 ASSIGNED_IP 时序边关闭旧边 + 新开边）。
预期：events_published=48、devices_anchored=9、assigned_ip_edges=10（其中 closed=1）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from campus_aegis.cli import app
from campus_aegis.core.errors import AdapterError, ValidationError
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.ingestion.file_source import JsonFileSource

FIXTURE = Path(__file__).parent / "fixtures" / "zeek" / "conn.log.jsonl"
REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_COPY = REPO_ROOT / "datasets" / "raw" / "sample-zeek" / "conn.log.jsonl"

GOOD_LINES = 48
BAD_LINES = 2
TOTAL_LINES = GOOD_LINES + BAD_LINES

runner = CliRunner()


def _invoke_json(args: list[str]) -> dict[str, Any]:
    """执行 CLI 并解析 stdout 中的 JSON（stdout 必须只含 JSON）。"""

    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


# --- (a) file_source：正常行 + 坏行计数 ---------------------------------------------------
def test_file_source_reads_fixture_and_counts_bad_lines() -> None:
    source = JsonFileSource(FIXTURE, source="s01_mirror_traffic")
    records = list(source.records())
    stats = source.stats()
    assert len(records) == GOOD_LINES
    assert stats["lines_read"] == TOTAL_LINES
    assert stats["bad_lines"] == BAD_LINES  # 坏行跳过并计数，不中断
    assert stats["files_seen"] == 1
    assert stats["records"] == GOOD_LINES
    assert all(isinstance(r, RawRecord) and r.source == "s01_mirror_traffic" for r in records)
    payload = records[0].payload
    assert payload["id.orig_h"] == "10.20.10.21"  # 保留原始 Zeek 点号字段
    assert {"ts", "uid", "proto", "duration", "conn_state"} <= set(payload)
    assert all(r.taint == "untrusted" for r in records)  # 南向原始内容默认 untrusted（§6.3）


def test_file_source_limit_stops_early() -> None:
    source = JsonFileSource(FIXTURE, source="s01_mirror_traffic", limit=10)
    records = list(source.records())
    stats = source.stats()
    assert len(records) == 10
    assert stats["lines_read"] == 10  # 前 10 行全为好行（坏行位于第 31/45 行）
    assert stats["bad_lines"] == 0


def test_file_source_directory_recursion_and_suffix_filter(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "a.jsonl").write_text('{"id.orig_h": "10.1.0.1"}\n', encoding="utf-8")
    (sub / "b.log").write_text('{"id.orig_h": "10.1.0.2"}\nbad-line\n', encoding="utf-8")
    (sub / "c.txt").write_text('{"id.orig_h": "10.1.0.3"}\n', encoding="utf-8")  # 后缀不匹配
    source = JsonFileSource(tmp_path, source="s-test")
    assert [p.name for p in source.files()] == ["a.jsonl", "b.log"]
    records = list(source.records())
    assert len(records) == 2
    assert source.stats() == {"lines_read": 3, "bad_lines": 1, "bad_files": 0, "files_seen": 2, "records": 2}


def test_file_source_missing_path_raises_validation_error(tmp_path: Path) -> None:
    source = JsonFileSource(tmp_path / "nope.jsonl", source="s-test")
    with pytest.raises(ValidationError, match="路径不存在"):
        list(source.records())


# --- (b) s01 poll()：产出 RawRecord、payload 保留原字段、无 path 报错 ----------------------
def test_s01_poll_yields_raw_records_with_original_fields(container: Any) -> None:
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")(config={"path": str(FIXTURE)})
    records = list(adapter.poll())
    assert len(records) == GOOD_LINES
    assert all(isinstance(r, RawRecord) and r.source == "s01_mirror_traffic" for r in records)
    first = records[0].payload
    assert first["id.orig_h"] == "10.20.10.21" and first["id.resp_p"] == 554
    assert first["service"] == "rtsp"
    assert adapter.last_file_source is not None
    assert adapter.last_file_source.stats()["bad_lines"] == BAD_LINES


def test_s01_poll_limit(container: Any) -> None:
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")(config={"path": str(FIXTURE)})
    assert len(list(adapter.poll(limit=5))) == 5


def test_s01_parse_accepts_dotted_zeek_fields(container: Any) -> None:
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    record = adapter.receive({"ts": 1793865635, "uid": "Cx1", "id.orig_h": "10.20.10.21", "id.orig_p": 49159, "id.resp_h": "10.21.5.9", "id.resp_p": 554, "proto": "tcp", "service": "rtsp"})
    event = adapter.parse(record)[0]
    assert event.payload["src_ip"] == "10.20.10.21"
    assert event.payload["dst_ip"] == "10.21.5.9"
    assert event.payload["dst_port"] == 554
    assert event.payload["ts"] == 1793865635  # 时序锚定需要保留原始 ts


def test_s01_poll_without_path_raises_with_guidance(container: Any) -> None:
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    with pytest.raises(AdapterError) as err:
        adapter.poll()
    message = str(err.value)
    assert "path" in message and "ingest file" in message  # 带指引的明确错误


# --- (c)+(d) CLI 端到端：事件发布、Device_UUID 锚定、ASSIGNED_IP 时序边 --------------------
def test_cli_ingest_file_end_to_end() -> None:
    payload = _invoke_json(["ingest", "file", "--path", str(FIXTURE)])
    assert payload["source"] == "zeek-jsonl"
    assert payload["path"] == str(FIXTURE)
    assert payload["adapter"] == "s01_mirror_traffic"
    assert payload["files_seen"] == 1
    assert payload["lines_read"] == TOTAL_LINES
    assert payload["bad_lines"] == BAD_LINES  # fixture 预埋的 2 条坏行全部计入
    assert payload["events_published"] == GOOD_LINES
    assert payload["devices_anchored"] == 9
    assert payload["anchor_breakdown"] == {"explicit": 1, "by_ip": 8}  # 两种锚定路径
    assert payload["assigned_ip_edges"] == 10  # 8 台单 IP + 摄像头漂移前后 2 条
    assert payload["graph"]["by_relation"]["ASSIGNED_IP"] == 10
    assert payload["graph"]["closed_edges"] == 1  # IP 漂移关闭旧时序边（§5.2.2）
    assert payload["cdc_stats"]["errors"] == 0
    assert payload["errors"] == []


def test_cli_ingest_file_limit() -> None:
    payload = _invoke_json(["ingest", "file", "--path", str(FIXTURE), "--limit", "10"])
    assert payload["lines_read"] == 10
    assert payload["events_published"] == 10
    assert payload["bad_lines"] == 0


def test_cli_ingest_file_rejects_unknown_source() -> None:
    result = runner.invoke(app, ["ingest", "file", "--path", str(FIXTURE), "--source", "pcap"])
    assert result.exit_code == 2
    assert "不支持的文件源类型" in result.output


def test_cli_ingest_file_missing_path_reports_errors_json(tmp_path: Path) -> None:
    result = runner.invoke(app, ["ingest", "file", "--path", str(tmp_path / "missing.jsonl")])
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["events_published"] == 0
    assert any("路径不存在" in e for e in payload["errors"])


def test_cli_ingest_file_rejects_unknown_adapter() -> None:
    result = runner.invoke(app, ["ingest", "file", "--path", str(FIXTURE), "--adapter", "s99_nope"])
    assert result.exit_code == 2
    assert "适配器未注册" in result.output


# --- 样例数据集副本与 metrics 表格 ---------------------------------------------------------
def test_sample_dataset_copy_in_sync_with_fixture() -> None:
    assert SAMPLE_COPY.exists(), "datasets/raw/sample-zeek/conn.log.jsonl 应与 fixture 同步存在"
    assert SAMPLE_COPY.read_bytes() == FIXTURE.read_bytes()


def test_cli_metrics_table_shows_actual_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "260")  # 加宽非 tty 控制台，避免 rich 折叠表头
    result = runner.invoke(app, ["metrics"])
    assert result.exit_code == 0, result.output
    assert "实测值" in result.output
    assert "达标" in result.output


def test_force_utf8_stdio_prevents_gbk_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows GBK 控制台写入 ✓/✗ 不得抛 UnicodeEncodeError（main() 入口已切 UTF-8）。"""

    import io
    import sys

    from campus_aegis.cli import _force_utf8_stdio

    gbk_stdout = io.TextIOWrapper(io.BytesIO(), encoding="gbk", errors="strict")
    monkeypatch.setattr(sys, "stdout", gbk_stdout)
    with pytest.raises(UnicodeEncodeError):
        gbk_stdout.write("✗")  # 修复前的崩溃现场
    _force_utf8_stdio()
    gbk_stdout.write("✓ ✗ —")  # 修复后：不抛异常
    gbk_stdout.flush()


def test_ingest_duplicates_keep_stdout_json(tmp_path: Path) -> None:
    line = json.dumps({"id.orig_h": "10.0.0.1", "ts": 1793865635, "uid": "duplicate"})
    path = tmp_path / "dup.jsonl"
    path.write_text(line + "\n" + line + "\n", encoding="utf-8")
    result = runner.invoke(app, ["ingest", "file", "--path", str(path)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["events_published"] == 1
    assert payload["pipeline_stats"]["rejected"] == 1


def test_file_bom_bad_encoding_and_limit_boundary(tmp_path: Path) -> None:
    (tmp_path / "a.jsonl").write_bytes(b'\xef\xbb\xbf{"src_ip":"10.0.0.1"}\n\xd6\xd0\n{"src_ip":"10.0.0.2"}\n')
    (tmp_path / "b.jsonl").write_text('{"src_ip":"10.0.0.3"}\n', encoding="utf-8")
    source = JsonFileSource(tmp_path, source="test", limit=2)
    assert len(list(source.records())) == 2
    assert source.stats() == {"records": 2, "lines_read": 3, "bad_lines": 1, "bad_files": 0, "files_seen": 1}


def test_file_unreadable_does_not_stop_batch(tmp_path: Path, monkeypatch) -> None:
    blocked = tmp_path / "a.jsonl"
    blocked.write_text("{}\n", encoding="utf-8")
    (tmp_path / "b.jsonl").write_text("{}\n", encoding="utf-8")
    original = Path.open
    def guarded(path, *args, **kwargs):
        if path == blocked:
            raise PermissionError("locked")
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", guarded)
    source = JsonFileSource(tmp_path, source="test")
    assert len(list(source.records())) == 1
    assert source.stats()["bad_files"] == 1


@pytest.mark.parametrize("ts", ["not-a-timestamp", 1e300, "1793865635"])
def test_ingest_timestamp_tolerance(tmp_path: Path, ts) -> None:
    path = tmp_path / "timestamps.jsonl"
    path.write_text(json.dumps({"id.orig_h": "10.0.0.1", "ts": ts}) + "\n", encoding="utf-8")
    payload = _invoke_json(["ingest", "file", "--path", str(path)])
    assert payload["events_published"] == 1
    assert payload["ts_parse_failures"] == (0 if ts == "1793865635" else 1)
