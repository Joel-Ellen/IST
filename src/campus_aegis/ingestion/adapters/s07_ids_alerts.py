"""#7 边界与内网检测告警（设计方案 §4.4 #7；攻击链种子线索）。"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from campus_aegis.core.errors import AdapterError
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.file_source import JsonFileSource
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s07_ids_alerts")
class IdsAlertAdapter(SourceAdapter):
    """Suricata EVE JSON / Syslog（Suricata、WAF、防火墙）。"""

    source_index = 7
    name = "s07_ids_alerts"
    title = "边界与内网检测告警"
    protocols = ["EVE JSON", "Syslog", "SNMP Trap"]
    components = ["Suricata", "WAF", "Firewall"]
    core_fields = ["签名告警", "C2 外联", "南北向拦截", "signature_id", "severity", "五元组"]
    purpose = "L1 签名层输入、攻击链种子线索（§5.5.2）"
    design_ref = "§4.4 #7 / §5.5.1"
    default_event_type = EventType.ALERT
    default_topic = EventBusTopic.ALERT_DETECTED.value
    last_file_source: JsonFileSource | None = None

    def poll(self, *, since: datetime | None = None, limit: int = 1000) -> Iterator[RawRecord]:
        """Replay alert records from an offline EVE JSONL file without time filtering."""
        path = self.config.get("path")
        if not path:
            raise AdapterError("s07_ids_alerts.poll requires config['path'] for offline EVE replay")
        source = JsonFileSource(path, source=self.name)
        self.last_file_source = source
        count = 0
        for record in source.records():
            if record.payload.get("event_type") != "alert":
                continue
            yield record
            count += 1
            if limit > 0 and count >= limit:
                break

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        alert = raw.get("alert", raw)
        payload = {
            "rule_id": str(alert.get("signature_id") or alert.get("rule_id") or ""),
            "title": alert.get("signature") or alert.get("title") or "unknown",
            "severity_raw": alert.get("severity"),
            "category": alert.get("category"),
            "src_ip": raw.get("src_ip"),
            "dst_ip": raw.get("dest_ip") or raw.get("dst_ip"),
            "src_port": raw.get("src_port"),
            "dst_port": raw.get("dest_port") or raw.get("dst_port"),
            "protocol": raw.get("proto"),
            "device_uuid": raw.get("device_uuid"),
            "attck_ids": alert.get("attack_ids") or raw.get("attck_ids") or [],
            "raw_excerpt": alert.get("payload_printable") or raw.get("raw"),
            "action": alert.get("action"),  # allowed / blocked
        }
        event = self.make_event(
            record,
            payload={k: v for k, v in payload.items() if v is not None},
            key=payload.get("src_ip") or payload.get("device_uuid"),
        )
        event.headers["untrusted_excerpt"] = True  # 原文摘录为 untrusted，入提示需围栏（§6.3）
        return [event]
