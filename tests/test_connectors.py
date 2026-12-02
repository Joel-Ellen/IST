"""s12 真实连接器：NetBox/ITSM/EPSS/TAXII 线级桩（真实 HTTP over 回环 TCP）。

桩只模拟外部系统的 API 形态（路径/参数/分页结构），不冒充真实 NetBox/OpenCTI 验收；
真实服务验收由 AEGIS_TEST_NETBOX_URL 等环境门控的集成测试承担。
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from campus_aegis.core.errors import AdapterError, ConfigurationError
from campus_aegis.ingestion.adapters.s12_cmdb_intel import CmdbIntelAdapter
from campus_aegis.ingestion.cursors import Cursor

UTC = timezone.utc


def iso(seconds: int) -> str:
    return (datetime(2026, 1, 1, tzinfo=UTC).replace(second=0, microsecond=0)).replace(hour=0).isoformat()


class WireServer:
    def __init__(self, wire):
        self._wire = wire

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                parsed = urlparse(self.path)
                status, payload, headers = self.server.wire("GET", parsed.path, parse_qs(parsed.query))
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.wire = wire  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> WireServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def make_adapter(base_url: str, **config) -> CmdbIntelAdapter:
    return CmdbIntelAdapter(config={"base_url": base_url, "min_interval_s": 0, **config})


def test_netbox_pagination_and_timestamp_cursor():
    seen = []

    def wire(method, path, params, body=None):
        seen.append({"path": path, "params": params})
        if path == "/api/dcim/devices/" and "last_updated__gte" in params:
            return 200, {"results": [{
                "id": 7, "name": "ap-7", "last_updated": "2026-01-01T10:00:00Z",
                "status": {"value": "active"}, "device_type": {"model": "AP-300"},
                "site": {"name": "图书馆"}, "role": {"name": "无线接入"},
            }], "next": None}, None
        if path == "/api/dcim/devices/" and "offset" in params:
            return 200, {"results": [{"id": 2, "name": "dev-2", "last_updated": "2026-01-01T01:00:00Z"}], "next": None}, None
        if path == "/api/dcim/devices/":
            return 200, {
                "results": [{"id": 1, "name": "dev-1", "last_updated": "2026-01-01T00:00:00Z"}],
                "next": "/api/dcim/devices/?offset=50",
            }, None
        raise AssertionError(f"意外路径: {path}")

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, source_system="netbox")
        records, next_cursor = adapter.fetch_batch(None, limit=100)
        assert [r["asset_id"] for r in records] == [1, 2]
        assert next_cursor is not None and next_cursor.kind == "timestamp"
        # 第二轮带游标：请求参数必须包含 last_updated__gte 重叠窗口
        records2, _ = adapter.fetch_batch(next_cursor, limit=100)
        assert records2[0]["name"] == "ap-7"
        assert any("last_updated__gte" in call["params"] for call in seen)
    finally:
        server.stop()


@pytest.mark.parametrize("maximum,success", [(10, True), (2, False)])
def test_netbox_equal_timestamps_are_not_truncated_at_page_budget(maximum, success):
    def wire(method, path, params, body=None):
        offset = int(params.get("offset", ["0"])[0])
        return 200, {"results": [{"id": offset + 1, "last_updated": "2026-01-01T00:00:00Z"}],
                     "next": server.url + f"/api/dcim/devices/?offset={offset + 1}" if offset < 2 else None}, None

    server = WireServer(wire).start()
    adapter = make_adapter(server.url, source_system="netbox", max_window_records=maximum)
    try:
        if success:
            rows, cursor = adapter.fetch_batch(None, limit=1)
            assert [row["asset_id"] for row in rows] == [1, 2, 3]
            assert cursor.value == "2026-01-01T00:00:00+00:00"
        else:
            with pytest.raises(AdapterError, match="拒绝截断推进游标"):
                adapter.fetch_batch(None, limit=1)
    finally:
        adapter.close()
        server.stop()


@pytest.mark.parametrize("fault", [None, "missing_count", "short_page", "duplicate", "wrong_action"])
def test_netbox_deletion_stream_requires_authoritative_complete_records(fault):
    row = {"id": 11, "changed_object_id": 7, "changed_object_type": "dcim.device",
           "action": {"value": "delete"}, "time": "2026-01-01T00:00:00Z"}
    if fault == "wrong_action":
        row["action"] = "update"
    payload = {"results": [row], "next": None, "count": 1}
    if fault == "missing_count":
        payload.pop("count")
    elif fault == "short_page":
        payload["count"] = 2
    elif fault == "duplicate":
        payload.update(results=[row, row], count=2)

    def wire(method, path, params, body=None):
        assert path == "/api/core/object-changes/"
        assert params["action"] == ["delete"]
        return 200, payload, None

    server = WireServer(wire).start()
    adapter = make_adapter(server.url, source_system="netbox_deletions")
    try:
        assert adapter.cursor_system == "netbox_deletions"
        if fault:
            with pytest.raises(AdapterError):
                adapter.fetch_batch(None, 10)
        else:
            from campus_aegis.graph.backends.memory import InMemoryGraphStore
            from campus_aegis.graph.cdc import CdcGraphWriter
            from campus_aegis.ingestion.base import RawRecord
            from campus_aegis.models.graph import GraphNode, NodeLabel

            records, cursor = adapter.fetch_batch(None, 10)
            event = adapter.parse(RawRecord(source=adapter.name, payload=records[0]))[0]
            assert event.key == "7" and cursor.system == "netbox_deletions"
            store = InMemoryGraphStore()
            store.upsert_node(GraphNode(node_id="7", label=NodeLabel.ASSET,
                props={"device_uuid": "7", "status": "active"}, evidence_ids=["observed"]))
            writer = CdcGraphWriter(store, None)
            writer.on_event(event)
            node = store.get_node(NodeLabel.ASSET, "7")
            assert node.props["status"] == "active" and node.props["netbox_ledger_status"] == "deleted"
            assert node.evidence_ids == ["observed"]
            old = {**records[0], "ledger_status": "registered", "last_updated": "2025-12-31T00:00:00Z"}
            writer.on_event(adapter.parse(RawRecord(source=adapter.name, payload=old))[0])
            assert store.get_node(NodeLabel.ASSET, "7").props["netbox_ledger_status"] == "deleted"
    finally:
        adapter.close()
        server.stop()


def test_netbox_record_envelope_fields():
    def wire(method, path, params, body=None):
        return 200, {"results": [{
            "id": 3, "name": "core-sw", "last_updated": "2026-01-01T00:00:00Z",
            "status": {"value": "active"}, "device_type": {"model": "S5735"},
            "site": {"name": "信息楼"}, "role": {"name": "核心交换"},
            "primary_ip4": {"address": "10.1.1.1/24"},
            "custom_fields": {"device_uuid": "uuid-core"},
        }], "next": None}, None

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, source_system="netbox")
        records, _ = adapter.fetch_batch(None, limit=10)
        record = records[0]
        assert record["kind"] == "ledger" and record["source_system"] == "netbox"
        assert record["device_uuid"] == "uuid-core"
        assert record["primary_ip4"] == "10.1.1.1/24"
        assert record["type"] == "S5735" and record["site"] == "信息楼"
    finally:
        server.stop()


def test_itsm_unpaged_with_updated_field():
    def wire(method, path, params, body=None):
        return 200, [
            {"id": "CHG-1", "title": "换端口", "updated_at": "2026-01-01T02:00:00Z", "asset_id": "a-1"},
            {"id": "CHG-2", "title": "加策略", "updated_at": "2026-01-01T03:00:00Z"},
        ], None

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, source_system="itsm", paged=False)
        records, next_cursor = adapter.fetch_batch(None, limit=10)
        assert [r["ticket_id"] for r in records] == ["CHG-1", "CHG-2"]
        assert next_cursor.kind == "timestamp" and "03:00" in next_cursor.value
    finally:
        server.stop()


def test_epss_snapshot_is_idempotent_per_date():
    def wire(method, path, params, body=None):
        assert params.get("date") == ["2026-01-01"]
        return 200, {"data": [{"cve": "CVE-2026-0001", "epss": "0.9", "percentile": "0.99"}]}, None

    server = WireServer(wire).start()
    try:
        adapter = make_adapter(server.url, source_system="epss")
        cursor = Cursor(source="s12_cmdb_intel", system="", kind="opaque", value="2026-01-01")
        records, next_cursor = adapter.fetch_batch(cursor, limit=10)
        assert records[0]["cve"] == "CVE-2026-0001" and records[0]["kind"] == "epss"
        assert next_cursor == cursor  # 同日期幂等：不推进
    finally:
        server.stop()


def test_taxii_discovery_collections_objects_with_added_after():
    base = {}

    def wire(method, path, params, body=None):
        if path.endswith("/taxii2/"):
            return 200, {"api_roots": [base["url"] + "/taxii2/"], "default": base["url"] + "/taxii2/collections/"}, None
        if path.endswith("/collections/"):
            return 200, {"collections": [{"id": "col-1", "objects_url": base["url"] + "/taxii2/collections/col-1/objects/"}]}, None
        if path.endswith("/objects/"):
            assert params.get("added_after") == ["2026-01-01T00:00:00Z"]
            return 200, {"objects": [{
                "id": "indicator--abc", "type": "indicator", "name": "1.2.3.4",
                "modified": "2026-01-02T00:00:00Z",
            }]}, None
        raise AssertionError(f"意外路径: {path}")

    server = WireServer(wire).start()
    base["url"] = server.url
    try:
        adapter = make_adapter(server.url, source_system="taxii", discovery_url=f"{server.url}/taxii2/")
        cursor = Cursor(source="s12_cmdb_intel", system="", kind="timestamp", value="2026-01-01T00:00:00Z")
        records, next_cursor = adapter.fetch_batch(cursor, limit=10)
        assert records[0]["stix_id"] == "indicator--abc" and records[0]["ioc_value"] == "1.2.3.4"
        assert next_cursor.kind == "timestamp" and "01-02" in next_cursor.value
    finally:
        server.stop()


def test_unsupported_system_raises_and_missing_base_url_is_configuration_error():
    adapter = CmdbIntelAdapter(config={"base_url": "http://127.0.0.1:1", "source_system": "misp"})
    with pytest.raises(AdapterError, match="暂不支持"):
        adapter.fetch_batch(None, 10)
    unconfigured = CmdbIntelAdapter(config={"source_system": "netbox"})
    with pytest.raises(ConfigurationError, match="base_url"):
        unconfigured.fetch_batch(None, 10)

