"""#9 门禁与一卡通（设计方案 §4.4 #9；物理-网络跨域时空互验）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s09_access_control")
class AccessControlAdapter(SourceAdapter):
    """MQTT / HTTP Webhook / 门禁库 CDC。"""

    source_index = 9
    name = "s09_access_control"
    title = "门禁与一卡通"
    protocols = ["MQTT", "HTTP Webhook", "DB CDC"]
    components = ["access-control-connector", "debezium"]
    core_fields = ["刷卡时间", "房间号", "卡号(假名化)", "强开门/多次试错事件", "门磁状态"]
    purpose = "物理域事件入溯源图（DOOR_OPEN）、跨域时空互验（深夜进机房 + 新设备入网）"
    design_ref = "§4.4 #9 / §5.5.1 / §5.5.4"
    default_event_type = EventType.PHYSICAL_EVENT

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "room_id": raw.get("room_id") or raw.get("room"),
            "building": raw.get("building"),
            "door_id": raw.get("door_id"),
            "card_pseudo": raw.get("card_pseudo") or raw.get("card_no"),
            "person_id": raw.get("person_id"),
            "swipe_at": raw.get("swipe_at") or raw.get("ts"),
            "event": raw.get("event"),  # swipe / forced_open / retry_limit / door_held
            "forced_open": raw.get("forced_open", False),
            "retry_count": raw.get("retry_count"),
            "granted": raw.get("granted"),
        }
        return [
            self.make_event(record, payload={k: v for k, v in payload.items() if v is not None}, key=payload.get("room_id"))
        ]