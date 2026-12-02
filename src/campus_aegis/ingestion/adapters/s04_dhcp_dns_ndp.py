"""#4 DHCP / DNS / IPv6 NDP（设计方案 §4.4 #4；动态 IP 漂移消解与厂商先验）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s04_dhcp_dns_ndp")
class DhcpDnsNdpAdapter(SourceAdapter):
    """Syslog / Zeek 脚本采集 DHCP、DNS、NDP。"""

    source_index = 4
    name = "s04_dhcp_dns_ndp"
    title = "DHCP/DNS/IPv6 NDP"
    protocols = ["DHCP", "DNS", "IPv6 NDP", "Syslog"]
    components = ["Zeek", "dnsmasq", "ISC DHCP"]
    core_fields = ["DHCP Option 55/60", "Hostname", "DNS 域名序列", "SLAAC 映射", "租约起止"]
    purpose = "动态 IP 漂移消解（ASSIGNED_IP 时序边）、厂商先验（模态一 xstat）"
    design_ref = "§4.4 #4 / §5.2.2 / §5.2.3"
    default_event_type = EventType.PASSIVE_FLOW

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        kind = (raw.get("kind") or "dhcp").lower()
        event_type = {
            "dhcp": EventType.TOPOLOGY_CHANGE,
            "dns": EventType.PASSIVE_FLOW,
            "ndp": EventType.TOPOLOGY_CHANGE,
        }.get(kind, EventType.PASSIVE_FLOW)
        payload = {
            "kind": kind,
            "mac": raw.get("mac") or raw.get("chaddr"),
            "assigned_ip": raw.get("yiaddr") or raw.get("ip"),
            "lease_start": raw.get("lease_start") or raw.get("ts"),
            "lease_end": raw.get("lease_end"),
            "dhcp_option_55": raw.get("option_55") or raw.get("dhcp_option_55"),
            "dhcp_option_60": raw.get("option_60") or raw.get("vendor_class"),
            "hostname": raw.get("hostname"),
            "query_names": raw.get("query_names") or raw.get("dns_queries"),
            "slaac": raw.get("slaac", False),
            "device_uuid": raw.get("device_uuid"),
        }
        return [
            self.make_event(
                record,
                event_type=event_type,
                payload={k: v for k, v in payload.items() if v is not None},
                key=payload.get("mac") or payload.get("assigned_ip"),
            )
        ]