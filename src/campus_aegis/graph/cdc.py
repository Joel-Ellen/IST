"""流式 CDC 秒级图更新（设计方案 §5.2.3，采纳 Cartography 算子模式）。

监听源：PacketFence RADIUS Accounting Start/Stop、DHCP ACK、交换机 SNMP LinkUp/LinkDown Trap。
目标：图写入器 1s 内完成拓扑边更新（`GraphSettings.cdc_latency_budget_ms`）。
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any

from campus_aegis.core.errors import GraphStoreError
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.core.logging import get_logger
from campus_aegis.graph.anchoring import EntityAnchor
from campus_aegis.graph.store import GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

logger = get_logger(__name__)

#: CDC 关注的事件类型 → 处理器名
CDC_HANDLERS: dict[EventType, str] = {
    EventType.TOPOLOGY_CHANGE: "_on_topology_change",
    EventType.IDENTITY_BINDING: "_on_identity_binding",
    EventType.ASSET_UPSERT: "_on_asset_upsert",
    EventType.PASSIVE_FLOW: "_on_passive_flow",
}

CDC_TOPICS: tuple[str, ...] = (
    EventBusTopic.RAW_INGEST.value,
    EventBusTopic.ASSET_CHANGED.value,
    EventBusTopic.SHADOW_CANDIDATE.value,
    EventBusTopic.GRAPH_CDC.value,
)


class CdcGraphWriter:
    """订阅事件总线并增量写入图谱。"""

    def __init__(self, store: GraphStore, bus: Any, *, latency_budget_ms: int = 1000) -> None:
        self.store = store
        self.bus = bus
        self.latency_budget_ms = latency_budget_ms
        self.anchor = EntityAnchor(store)
        self._started = False
        self._stats = {"handled": 0, "written": 0, "slow": 0, "errors": 0}

    # -- 生命周期 ---------------------------------------------------------------------
    def start(self) -> None:
        if self._started:
            return
        for topic in CDC_TOPICS:
            self.bus.subscribe(topic, self.on_event)
        self._started = True
        logger.info("CdcGraphWriter 已启动（预算 %dms）", self.latency_budget_ms)

    def stop(self) -> None:
        self._started = False

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    # -- 事件处理 ---------------------------------------------------------------------
    def on_event(self, event: Event) -> None:
        handler_name = CDC_HANDLERS.get(event.event_type)
        if handler_name is None:
            return
        started = time.perf_counter()
        try:
            getattr(self, handler_name)(event)
            self._stats["handled"] += 1
        except Exception as exc:
            self._stats["errors"] += 1
            raise GraphStoreError("CDC graph update failed; event must remain unacknowledged") from exc
        elapsed_ms = (time.perf_counter() - started) * 1000
        if elapsed_ms > self.latency_budget_ms:
            self._stats["slow"] += 1
            logger.warning("CDC 超预算: %.1fms > %dms", elapsed_ms, self.latency_budget_ms)

    def _on_topology_change(self, event: Event) -> None:
        """交换机端口 / DHCP / 无线关联变化 → CONNECTS_VIA / ASSIGNED_IP 时序边。"""

        payload = event.payload
        raw = payload.get("raw", payload)
        mac = raw.get("mac") or raw.get("client_mac") or payload.get("source", {}).get("mac")
        ip = raw.get("assigned_ip") or raw.get("ip") or payload.get("source", {}).get("ip")
        if not mac and not ip:
            return
        device_uuid = self._device_uuid(raw, mac)
        if ip:
            self.anchor.assign_ip(device_uuid, ip, at=event.occurred_at, assignment_id=event.event_id,
                                  confidence=0.9, evidence_ids=[event.event_id])
            self._stats["written"] += 1
        switch_id, port = raw.get("switch_id"), raw.get("port")
        if switch_id and port:
            self._upsert_switch_port(device_uuid, switch_id, port, raw, event)

    def _on_identity_binding(self, event: Event) -> None:
        """RADIUS Accounting → BOUND_TO（设备-身份强绑定）。"""

        payload = event.payload
        raw = payload.get("raw", payload)
        mac = raw.get("mac")
        account = raw.get("account")
        if not mac or not account:
            return
        device_uuid = self._device_uuid(raw, mac, account=account)
        self.store.upsert_node(
            GraphNode(node_id=account, label=NodeLabel.ACCOUNT, props={"principal": account}, source="cdc")
        )
        self.store.upsert_node(
            GraphNode(node_id=device_uuid, label=NodeLabel.ASSET, props={"device_uuid": device_uuid, "macs": [mac]}, source="cdc")
        )
        self.store.upsert_edge(
            GraphEdge(
                edge_id=f"e-bound-{device_uuid}-{account}",
                rel_type=RelationType.BOUND_TO,
                src_label=NodeLabel.ASSET,
                src_id=device_uuid,
                dst_label=NodeLabel.ACCOUNT,
                dst_id=account,
                props={"method": "radius_accounting"},
                confidence=0.95,
                evidence_ids=[event.event_id],
                source="cdc",
            )
        )
        person_id = raw.get("person_id") or raw.get("responsible_person_id")
        org_id = raw.get("org_id") or raw.get("owner_org_id")
        if person_id:
            self.store.upsert_node(GraphNode(
                node_id=str(person_id), label=NodeLabel.PERSON,
                props={"person_id": str(person_id)}, source="cdc", evidence_ids=[event.event_id],
            ))
            self.store.upsert_edge(GraphEdge(
                edge_id=f"e-auth-{account}-{person_id}", rel_type=RelationType.AUTHENTICATED_BY,
                src_label=NodeLabel.ACCOUNT, src_id=account,
                dst_label=NodeLabel.PERSON, dst_id=str(person_id),
                props={"method": "directory"}, confidence=0.95,
                evidence_ids=[event.event_id], source="cdc",
            ))
            if org_id:
                self.store.upsert_node(GraphNode(
                    node_id=str(org_id), label=NodeLabel.ORGANIZATION,
                    props={"name": raw.get("org_name") or str(org_id)}, source="cdc", evidence_ids=[event.event_id],
                ))
                self.store.upsert_edge(GraphEdge(
                    edge_id=f"e-member-{person_id}-{org_id}", rel_type=RelationType.MEMBER_OF,
                    src_label=NodeLabel.PERSON, src_id=str(person_id),
                    dst_label=NodeLabel.ORGANIZATION, dst_id=str(org_id),
                    props={"method": "directory"}, confidence=0.95,
                    evidence_ids=[event.event_id], source="cdc",
                ))
        self._stats["written"] += 1

    def _on_asset_upsert(self, event: Event) -> None:
        """NetBox / ITSM 台账 → Asset 节点与 OWNED_BY / LOCATED_AT。"""

        payload = event.payload
        raw = payload.get("raw", payload)
        device_uuid = raw.get("device_uuid") or raw.get("asset_id")
        if not device_uuid:
            return
        if raw.get("source_system") == "netbox" and raw.get("ledger_status"):
            changed_at = datetime.fromisoformat(str(raw["last_updated"]).replace("Z", "+00:00"))
            if changed_at.tzinfo is None:
                raise ValueError("NetBox 台账时间必须带时区")
            existing = self.store.get_node(NodeLabel.ASSET, str(device_uuid))
            previous = existing.props.get("netbox_ledger_updated_at") if existing else None
            if previous:
                previous_time = datetime.fromisoformat(str(previous))
                if previous_time > changed_at or (previous_time == changed_at
                        and existing.props.get("netbox_ledger_status") == "deleted"
                        and raw["ledger_status"] != "deleted"):
                    return
            props = dict(existing.props) if existing else {"device_uuid": device_uuid}
            props.update(netbox_ledger_status=raw["ledger_status"],
                         netbox_ledger_updated_at=changed_at.isoformat())
            if raw.get("source_change_id") is not None:
                props["netbox_change_id"] = raw["source_change_id"]
            ledger_node = (existing.model_copy(deep=True, update={"props": props}) if existing else
                           GraphNode(node_id=str(device_uuid), label=NodeLabel.ASSET, props=props, source="cdc"))
            self.store.upsert_node(ledger_node)
            self._stats["written"] += 1
            if raw["ledger_status"] == "deleted":
                return
        props = {k: v for k, v in raw.items() if k in {
            "name", "type", "asset_type", "criticality", "vendor", "model", "status", "zone_id", "zone",
        }}
        if raw.get("asset_type") and not props.get("type"):
            props["type"] = raw["asset_type"]  # 适配器字段名 asset_type，图内沿用 type
        props["device_uuid"] = device_uuid
        if raw.get("org_id") or raw.get("owner_org_id"):
            props["owner_org_id"] = raw.get("org_id") or raw.get("owner_org_id")
        if raw.get("space_id"):
            props["space_id"] = raw["space_id"]
        if raw.get("person_id") or raw.get("responsible_person_id"):
            props["responsible_person_id"] = raw.get("person_id") or raw.get("responsible_person_id")
        self.store.upsert_node(GraphNode(node_id=str(device_uuid), label=NodeLabel.ASSET, props=props, source="cdc"))
        self._upsert_owner_location(str(device_uuid), raw, event)
        self._stats["written"] += 1

    def _upsert_owner_location(self, device_uuid: str, raw: dict[str, Any], event: Event) -> None:
        """台账归属/位置 → OWNED_BY / LOCATED_AT / PART_OF（检测上下文与 M2 的真实数据入口）。"""

        org_id = raw.get("org_id") or raw.get("owner_org_id")
        if org_id:
            self.store.upsert_node(GraphNode(
                node_id=str(org_id), label=NodeLabel.ORGANIZATION,
                props={"name": raw.get("org_name") or str(org_id)}, source="cdc",
                evidence_ids=[event.event_id],
            ))
            self.store.upsert_edge(GraphEdge(
                edge_id=f"e-owned-{device_uuid}-{org_id}", rel_type=RelationType.OWNED_BY,
                src_label=NodeLabel.ASSET, src_id=device_uuid,
                dst_label=NodeLabel.ORGANIZATION, dst_id=str(org_id),
                props={"method": "cmdb", "source_system": raw.get("source_system")},
                valid_from=event.occurred_at, confidence=0.9,
                evidence_ids=[event.event_id], source="cdc",
            ))
        space_id = raw.get("space_id")
        building_id = raw.get("building_id")
        if space_id:
            self.store.upsert_node(GraphNode(
                node_id=str(space_id), label=NodeLabel.SPACE,
                props={"building": building_id, "room": raw.get("room"), "floor": raw.get("floor")},
                source="cdc", evidence_ids=[event.event_id],
            ))
            self.store.upsert_edge(GraphEdge(
                edge_id=f"e-located-{device_uuid}-{space_id}", rel_type=RelationType.LOCATED_AT,
                src_label=NodeLabel.ASSET, src_id=device_uuid,
                dst_label=NodeLabel.SPACE, dst_id=str(space_id),
                props={"method": "cmdb"}, valid_from=event.occurred_at, confidence=0.9,
                evidence_ids=[event.event_id], source="cdc",
            ))
            if building_id:
                self.store.upsert_node(GraphNode(
                    node_id=str(building_id), label=NodeLabel.SPACE,
                    props={"building": building_id}, source="cdc", evidence_ids=[event.event_id],
                ))
                self.store.upsert_edge(GraphEdge(
                    edge_id=f"e-part-{space_id}-{building_id}", rel_type=RelationType.PART_OF,
                    src_label=NodeLabel.SPACE, src_id=str(space_id),
                    dst_label=NodeLabel.SPACE, dst_id=str(building_id),
                    props={"method": "cmdb"}, valid_from=event.occurred_at, confidence=0.9,
                    evidence_ids=[event.event_id], source="cdc",
                ))

    def _on_passive_flow(self, event: Event) -> None:
        """镜像流量 → NetworkSession 节点 + SESSION_OF/COMMUNICATES_WITH（V1.1 新增实体）。"""

        payload = event.payload
        raw = payload.get("raw", payload)
        src = raw.get("src_ip") or payload.get("source", {}).get("ip")
        dst = raw.get("dst_ip") or payload.get("destination", {}).get("ip")
        if not src or not dst:
            return
        session_id = f"ns-{event.event_id}"
        self.store.upsert_node(
            GraphNode(
                node_id=session_id,
                label=NodeLabel.NETWORK_SESSION,
                props={"src_ip": src, "dst_ip": dst, "ja4": raw.get("ja4")},
                source="cdc",
            )
        )
        self._stats["written"] += 1

    # -- 内部工具 ---------------------------------------------------------------------
    def _device_uuid(self, raw: dict[str, Any], mac: str | None, *, account: str | None = None) -> str:
        if raw.get("device_uuid"):
            return str(raw["device_uuid"])
        result = self.anchor.anchor(
            mac=mac,
            account_8021x=account or raw.get("account"),
            switch_port_fingerprint=raw.get("nas_port") or raw.get("port_id"),
            tls_client_cert=raw.get("tls_client_cert"),
        )
        return result.device_uuid

    def _upsert_switch_port(self, device_uuid: str, switch_id: str, port: str, raw: dict[str, Any], event: Event) -> None:
        port_id = f"{switch_id}/{port}"
        self.store.upsert_node(
            GraphNode(
                node_id=port_id,
                label=NodeLabel.SWITCH_PORT,
                props={
                    "switch": switch_id,
                    "port": port,
                    "vlan": raw.get("vlan"),
                    "patch_panel": raw.get("patch_panel"),
                    "poe_watt": raw.get("poe_watt"),
                },
                source="cdc",
            )
        )
        self.store.upsert_node(
            GraphNode(node_id=device_uuid, label=NodeLabel.ASSET, props={"device_uuid": device_uuid}, source="cdc")
        )
        self.store.upsert_edge(
            GraphEdge(
                edge_id=f"e-via-{device_uuid}-{port_id}",
                rel_type=RelationType.CONNECTS_VIA,
                src_label=NodeLabel.ASSET,
                src_id=device_uuid,
                dst_label=NodeLabel.SWITCH_PORT,
                dst_id=port_id,
                props={"method": "snmp_lldp"},
                confidence=0.9,
                evidence_ids=[event.event_id],
                source="cdc",
            )
        )
        self._stats["written"] += 1
