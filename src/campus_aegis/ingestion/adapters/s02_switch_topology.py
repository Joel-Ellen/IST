"""#2 交换机拓扑与端口状态（设计方案 §4.4 #2；物理定位与影子比对数据源）。"""

from __future__ import annotations

from campus_aegis.core.events import Event, EventType
from campus_aegis.ingestion.base import RawRecord, SourceAdapter
from campus_aegis.ingestion.registry import ADAPTERS


@ADAPTERS.decorator("s02_switch_topology")
class SwitchTopologyAdapter(SourceAdapter):
    """SNMP v2c/v3 + LLDP/CDP + ARP（PacketFence 采集）。"""

    source_index = 2
    name = "s02_switch_topology"
    title = "交换机拓扑与端口状态"
    protocols = ["SNMP v2c/v3", "LLDP", "CDP", "ARP", "SNMP Trap"]
    components = ["PacketFence", "net-snmp"]
    core_fields = ["MAC 表", "VLAN", "接入交换机与物理端口", "PoE 供电功率特征", "LinkUp/LinkDown Trap"]
    purpose = "物理位置定位（HAN 元路径一跳）、影子比对、CDC 秒级图更新"
    design_ref = "§4.4 #2 / §5.2.3 / §5.3"
    default_event_type = EventType.TOPOLOGY_CHANGE

    def parse(self, record: RawRecord) -> list[Event]:
        raw = record.payload
        events: list[Event] = []
        switch_id = raw.get("switch_id") or raw.get("switch")
        for port in raw.get("ports", [raw] if raw.get("port") else []):
            payload = {
                "switch_id": switch_id,
                "port": port.get("port"),
                "vlan": port.get("vlan"),
                "mac_table": port.get("mac_table", []),
                "patch_panel": port.get("patch_panel"),
                "poe_watt": port.get("poe_watt"),
                "oper_status": port.get("oper_status"),
                "lldp_neighbor": port.get("lldp_neighbor"),
                "trap": port.get("trap") or raw.get("trap"),
            }
            events.append(
                self.make_event(
                    record,
                    payload={k: v for k, v in payload.items() if v is not None},
                    key=f"{switch_id}/{port.get('port')}",
                )
            )
        return events