"""实体锚定与 IP 时序轨迹（设计方案 §5.2.2 Device_UUID 复合实体锚定）。"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from campus_aegis.core.ids import AnchorResult, anchor_entity
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.graph.store import GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

logger = get_logger(__name__)


class EntityAnchor:
    """把原始采集字段锚定为图谱实体，并维护 ASSIGNED_IP 时序边。"""

    def __init__(self, store: GraphStore | None = None) -> None:
        self.store = store

    def anchor(self, *, mac: str | None = None, account_8021x: str | None = None, switch_port_fingerprint: str | None = None, tls_client_cert: str | None = None) -> AnchorResult:
        return anchor_entity(
            mac=mac,
            account_8021x=account_8021x,
            switch_port_fingerprint=switch_port_fingerprint,
            tls_client_cert=tls_client_cert,
        )

    def ensure_ip_node(self, ip: str, *, version: str = "v4", slaac: bool = False) -> GraphNode:
        return GraphNode(
            node_id=ip,
            label=NodeLabel.IP_ADDRESS,
            props={"ip": ip, "version": version, "slaac_bool": slaac},
            source="entity_anchor",
        )

    def assign_ip(
        self,
        device_uuid: str,
        ip: str,
        *,
        at: datetime | None = None,
        confidence: float = 1.0,
        evidence_ids: list[str] | None = None,
        version: str = "v4",
        slaac: bool = False,
        assignment_id: str | None = None,
    ) -> GraphEdge | None:
        """为新 IP 创建时序边；若当前有效边指向不同 IP，则先关闭旧边（保留历史轨迹）。

        DHCP 租约更替或漫游换 IP 时不改变资产主键（§5.2.2）。
        """

        moment = at or utcnow()
        if self.store is None:
            logger.debug("未绑定图存储，跳过 assign_ip（device_uuid=%s ip=%s）", device_uuid, ip)
            return None
        self.store.upsert_node(self.ensure_ip_node(ip, version=version, slaac=slaac))
        active = [
            e
            for e in self.store.neighbors(device_uuid, rel_types=[RelationType.ASSIGNED_IP], direction="out")
            if e.valid_to is None
        ]
        if any(edge.valid_from > moment for edge in active):
            return None  # A delayed/replayed older lease cannot revert the current IP binding.
        for edge in active:
            if edge.dst_id == ip:
                return edge  # 已存在当前有效边
        self.store.close_active_edge(RelationType.ASSIGNED_IP, device_uuid, NodeLabel.IP_ADDRESS, at=moment)
        edge = GraphEdge(
            edge_id=f"e-{uuid.uuid5(uuid.NAMESPACE_URL, f'ip:{device_uuid}:{assignment_id}:{ip}').hex}" if assignment_id else f"e-{uuid.uuid4().hex[:16]}",
            rel_type=RelationType.ASSIGNED_IP,
            src_label=NodeLabel.ASSET,
            src_id=device_uuid,
            dst_label=NodeLabel.IP_ADDRESS,
            dst_id=ip,
            props={"assigned_at": moment.isoformat()},
            valid_from=moment,
            confidence=confidence,
            evidence_ids=evidence_ids or [],
            source="entity_anchor",
        )
        return self.store.upsert_edge(edge)

    def ip_history(self, device_uuid: str) -> list[dict[str, Any]]:
        """历史 IP 轨迹（供溯源，§5.2.2 / 附录 A 示例 Cypher）。"""

        if self.store is None:
            return []
        edges = self.store.neighbors(device_uuid, rel_types=[RelationType.ASSIGNED_IP], direction="out", limit=1000)
        history = [
            {
                "ip": e.dst_id,
                "valid_from": e.valid_from.isoformat(),
                "valid_to": e.valid_to.isoformat() if e.valid_to else None,
                "confidence": e.confidence,
                "evidence_ids": e.evidence_ids,
            }
            for e in edges
        ]
        return sorted(history, key=lambda item: item["valid_from"], reverse=True)
