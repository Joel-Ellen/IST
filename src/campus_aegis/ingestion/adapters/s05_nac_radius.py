"""#5 准入控制 NAC/RADIUS（设计方案 §4.4 #5；设备-身份强绑定）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s05_nac_radius")
class NacRadiusAdapter(SourceAdapter):
    """RADIUS Accounting / TACACS+（PacketFence + Keycloak）。"""

    source_index = 5
    name = "s05_nac_radius"
    title = "准入控制 NAC/RADIUS"
    protocols = ["RADIUS Accounting", "TACACS+", "802.1X", "CoA"]
    components = ["PacketFence", "Keycloak", "FreeRADIUS"]
    core_fields = ["学工号/访客身份", "角色 VLAN", "上下线事件", "Calling-Station-Id(MAC)", "NAS-Port"]
    purpose = "设备-身份强绑定（BOUND_TO 边）、Device_UUID 锚定键、准入与隔离执行回执"
    design_ref = "§4.4 #5 / §5.2.2 / §5.8.2"
    default_event_type = EventType.IDENTITY_BINDING

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        payload = {
            "account": raw.get("User-Name") or raw.get("account"),
            "mac": raw.get("Calling-Station-Id") or raw.get("mac"),
            "nas_port": raw.get("NAS-Port") or raw.get("nas_port"),
            "nas_ip": raw.get("NAS-IP-Address") or raw.get("nas_ip"),
            "framed_ip": raw.get("Framed-IP-Address") or raw.get("ip"),
            "vlan": raw.get("Tunnel-Private-Group-Id") or raw.get("vlan"),
            "acct_status": raw.get("Acct-Status-Type"),  # Start / Stop / Interim-Update
            "session_id": raw.get("Acct-Session-Id"),
            "coa_request": raw.get("coa_request", False),
            "identity_provider": raw.get("idp", "keycloak"),
        }
        return [
            self.make_event(record, payload={k: v for k, v in payload.items() if v is not None}, key=payload.get("mac"))
        ]