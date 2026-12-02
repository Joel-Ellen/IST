"""#3 无线控制器 WLC/AP 日志（设计方案 §4.4 #3；无线终端与 IoT 空间归属）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s03_wireless_wlc")
class WirelessWlcAdapter(SourceAdapter):
    """Syslog / 802.11 探针 / SNMP（WLC）。"""

    source_index = 3
    name = "s03_wireless_wlc"
    title = "无线控制器 WLC/AP 日志"
    protocols = ["Syslog", "802.11 Probe", "SNMP"]
    components = ["WLC", "PacketFence"]
    core_fields = ["终端 MAC", "关联 AP 与楼宇", "RSSI", "漫游轨迹", "802.1X 账号", "未注册 AP"]
    purpose = "无线终端/IoT 空间归属（RSSI 三边测量定楼层区域）、rogue AP 差分"
    design_ref = "§4.4 #3 / §5.3 / §5.1.3"
    default_event_type = EventType.TOPOLOGY_CHANGE

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "client_mac": raw.get("client_mac") or raw.get("mac"),
            "ap_id": raw.get("ap_id") or raw.get("ap"),
            "building": raw.get("building"),
            "floor": raw.get("floor"),
            "rssi": raw.get("rssi"),
            "neighbor_aps": raw.get("neighbor_aps", []),  # 相邻 3 AP RSSI，用于三边测量
            "roam_from_ap": raw.get("roam_from_ap"),
            "account_8021x": raw.get("account") or raw.get("username"),
            "ssid": raw.get("ssid"),
            "rogue_ap": raw.get("rogue_ap", False),
            "event": raw.get("event"),  # associate / disassociate / roam
        }
        return [
            self.make_event(record, payload={k: v for k, v in payload.items() if v is not None}, key=payload.get("client_mac"))
        ]