"""12 类数据源适配器与采集管道（§4.4 / §4.2 L2 / §5.9）。"""

from __future__ import annotations

import pytest

from campus_aegis.core.constants import DATA_SOURCE_TYPE_COUNT
from campus_aegis.core.events import EventType
from campus_aegis.ingestion.base import RawRecord, parse_many

SAMPLES = {
    "s01_mirror_traffic": {"id_orig_h": "10.0.0.5", "id_resp_h": "1.1.1.1", "id_orig_p": 5000, "id_resp_p": 443, "proto": "tcp", "ja4": "t13d"},
    "s02_switch_topology": {"switch_id": "sw-a1", "ports": [{"port": "Gi1/0/1", "vlan": 20, "poe_watt": 6.5, "mac_table": ["aa:bb:cc:dd:ee:ff"]}]},
    "s03_wireless_wlc": {"client_mac": "aa:bb:cc:dd:ee:ff", "ap_id": "ap-1", "building": "实验楼", "rssi": -55, "account": "2021001234", "event": "associate"},
    "s04_dhcp_dns_ndp": {"kind": "dhcp", "mac": "aa:bb:cc:dd:ee:ff", "yiaddr": "10.0.0.55", "option_60": "Hikvision", "hostname": "cam-304"},
    "s05_nac_radius": {"User-Name": "2021001234", "Calling-Station-Id": "aa:bb:cc:dd:ee:ff", "NAS-Port": "sw-a1/Gi1/0/1", "Acct-Status-Type": "Start"},
    "s06_host_telemetry": {"kind": "proc_exec", "host": "lab-pc-1", "pid": 4242, "cmdline": "powershell -enc", "device_uuid": "u-1"},
    "s07_ids_alerts": {"alert": {"signature_id": "2024001", "signature": "ET TROJAN C2", "severity": 1}, "src_ip": "10.0.0.5", "dest_ip": "1.1.1.1", "proto": "TCP"},
    "s08_video_surveillance": {"camera_ip": "10.20.0.9", "model": "DS-2CD2T47", "vendor": "Hikvision", "ptz_command": "left", "room_id": "space-304"},
    "s09_access_control": {"room_id": "space-304", "door_id": "door-1", "card_pseudo": "card-1", "event": "forced_open", "forced_open": True},
    "s10_lab_iot_ics": {"protocol": "modbus", "dst_ip": "10.30.0.7", "function_code": 6, "register": 40001, "write": True, "lab_id": "lab-3"},
    "s11_active_scan_results": {"host": "10.0.0.5", "port": 443, "engine": "httpx", "scan_profile": "L1", "title": "Hikvision", "favicon_hash": "mm3:999"},
    "s12_cmdb_intel": {"kind": "ledger", "source_system": "netbox", "asset_id": "a-1", "device_uuid": "u-1", "criticality": 4},
}


def test_adapter_registry_has_12_sources(container) -> None:
    registry = container.get("adapter_registry")
    assert registry.count() == DATA_SOURCE_TYPE_COUNT
    indices = sorted(cls.source_index for _, cls in registry)
    assert indices == list(range(1, DATA_SOURCE_TYPE_COUNT + 1))


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_each_adapter_parses_sample(container, name: str) -> None:
    adapter = container.get("adapter_registry").get(name)()
    record: RawRecord = adapter.receive(SAMPLES[name])
    events = adapter.parse(record)
    assert events, f"{name} 未产出事件"
    for event in events:
        assert isinstance(event.event_type, EventType)
        assert event.source == name
        assert event.taint == "untrusted", "南向原始内容必须标记 untrusted（§6.3）"


def test_adapter_metadata_complete(container) -> None:
    for name, cls in container.get("adapter_registry"):
        assert cls.title and cls.protocols and cls.core_fields and cls.purpose and cls.design_ref, f"{name} 元数据不完整"


def test_pipeline_masks_pii_and_publishes(container) -> None:
    from campus_aegis.core.events import EventBusTopic

    pipeline = container.get("ingest_pipeline")
    adapter = container.get("adapter_registry").get("s05_nac_radius")()
    record = adapter.receive({"User-Name": "13800138000", "Calling-Station-Id": "aa:bb:cc:dd:ee:ff", "Framed-IP-Address": "10.0.0.77"})
    events = pipeline.ingest(adapter, [record])
    assert len(events) == 1
    published = container.get("event_bus").history(EventBusTopic.RAW_INGEST.value, limit=5)
    assert published, "事件未发布到总线"
    masked = str(published[-1].payload)
    assert "13800138000" not in masked, "手机号未被脱敏（§5.9）"
    assert "<phone:" in masked
    assert pipeline.stats()["masked_fields"] >= 1


def test_pipeline_normalizes_to_ecs(container) -> None:
    pipeline = container.get("ingest_pipeline")
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    events = pipeline.ingest(adapter, [adapter.receive(SAMPLES["s01_mirror_traffic"])])
    payload = events[0].payload
    assert payload["ecs"]["version"]
    assert payload["source"]["ip"] == "10.0.0.5"
    assert payload["destination"]["ip"] == "1.1.1.1"
    assert payload["event"]["category"] == ["network"]
    assert "raw" in payload


def test_quality_auditor_dedup(container) -> None:
    pipeline = container.get("ingest_pipeline")
    adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    first = pipeline.ingest(adapter, [adapter.receive(SAMPLES["s01_mirror_traffic"])])
    second = pipeline.ingest(adapter, [adapter.receive(SAMPLES["s01_mirror_traffic"])])
    assert len(first) == 1
    assert second == [], "重复事件应被质量稽核去重"
    assert pipeline.stats()["rejected"] >= 1


def test_parse_many_tracks_status(container) -> None:
    adapter = container.get("adapter_registry").get("s09_access_control")()
    events = parse_many(adapter, [adapter.receive(SAMPLES["s09_access_control"])])
    assert len(events) == 1
    assert adapter.status.records_in == 1
    assert adapter.health_check().health.value in {"healthy", "unknown"}