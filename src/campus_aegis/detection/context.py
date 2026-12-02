"""告警资产上下文解析（设计方案 §5.5：真实定位与归属接入检测流程）。

检测层只消费可观测事实：资产节点属性与图谱中的
``CONNECTS_VIA -> SwitchPort -> LOCATED_AT -> Space -> PART_OF -> Space``、
``Asset -LOCATED_AT-> Space``、``Asset -OWNED_BY-> Organization`` 关系。
解析结果随 ``Alert.context`` 进入攻击链、事件、报告与北向接口；无法解析的字段
进入 ``unresolved``，不使用猜测值填充。
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.detection import Alert, AlertContext
from campus_aegis.models.graph import NodeLabel, RelationType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.graph.store import GraphStore
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class AlertContextResolver:
    """把告警关联到资产、房间/楼宇、安全区域与归属组织。"""

    def __init__(self, container: ServiceContainer | None = None, *, store: GraphStore | None = None) -> None:
        self.container = container
        if store is not None:
            self.store = store
        elif container is not None:
            try:
                self.store = container.get("graph_store")
            except KeyError:
                self.store = None
        else:
            self.store = None

    def resolve(
        self, *, device_uuid: str | None = None, asset_id: str | None = None,
        as_of: datetime | None = None,
    ) -> AlertContext:
        """解析告警上下文；``as_of`` 时刻的时序边才参与推理，避免用陈旧定位。"""

        as_of = as_of or utcnow()  # 缺省按当前时刻过滤，绝不把过期边当作当前定位
        lookup = device_uuid or asset_id
        if self.store is None:
            return AlertContext(asset_id=asset_id, unresolved=["graph_store_unavailable"])
        if not lookup:
            return AlertContext(unresolved=["device_uuid"])

        node = self.store.get_node(NodeLabel.ASSET, lookup)
        if node is None:
            return AlertContext(asset_id=asset_id or lookup, unresolved=["asset"])

        props = node.props or {}
        evidence: list[str] = [f"graph:node:{node.node_id}", *map(str, node.evidence_ids)]
        unresolved: list[str] = []

        asset_type = props.get("asset_type") or props.get("type")
        zone_id = props.get("zone_id") or props.get("zone")
        space_id = props.get("space_id") or props.get("room_id")
        building_id = props.get("building") or props.get("building_id")
        location_method: str | None = "asset_property" if space_id else None
        location_confidence: float | None = 1.0 if space_id else None

        # 1) 资产 → 空间（直接关系；多活跃边按置信度降序）
        if not space_id:
            edges = self._neighbors(node.node_id, [RelationType.LOCATED_AT], as_of=as_of)
            if edges:
                edge = edges[0]
                space_id = edge.dst_id
                location_method = "graph_topology"
                location_confidence = float(edge.confidence)
                evidence.append(f"graph:edge:{edge.edge_id}")
                evidence.extend(map(str, edge.evidence_ids))

        # 2) 资产 → 接入端口 → 房间（物理拓扑元路径）
        if not space_id:
            via_edges = self._neighbors(node.node_id, [RelationType.CONNECTS_VIA], as_of=as_of)
            for via in via_edges:
                located = self._neighbors(via.dst_id, [RelationType.LOCATED_AT], as_of=as_of)
                if not located:
                    continue
                edge = located[0]
                space_id = edge.dst_id
                location_method = "graph_topology"
                location_confidence = round(min(float(via.confidence), float(edge.confidence)), 4)
                evidence.extend([f"graph:edge:{via.edge_id}", f"graph:edge:{edge.edge_id}"])
                evidence.extend(map(str, via.evidence_ids))
                evidence.extend(map(str, edge.evidence_ids))
                break

        # 3) 空间 → 楼宇（房间级候选同时保留楼宇级定位）
        space_node = self.store.get_node(NodeLabel.SPACE, space_id) if space_id else None
        if space_node is not None:
            if not building_id:
                building_id = space_node.props.get("building") or space_node.props.get("building_id")
            if not building_id:
                for edge in self._neighbors(space_node.node_id, [RelationType.PART_OF], as_of=as_of):
                    building_id = edge.dst_id
                    evidence.append(f"graph:edge:{edge.edge_id}")
                    break
            if not zone_id:
                zone_id = space_node.props.get("zone") or space_node.props.get("zone_id")

        # 4) 归属组织：资产属性优先，其次显式 OWNED_BY 关系
        owner_org_id = props.get("owner_org_id")
        if not owner_org_id:
            for edge in self._neighbors(node.node_id, [RelationType.OWNED_BY], as_of=as_of):
                if edge.dst_id:
                    owner_org_id = edge.dst_id
                    evidence.append(f"graph:edge:{edge.edge_id}")
                    evidence.extend(map(str, edge.evidence_ids))
                    break

        if not space_id:
            unresolved.append("location")
        if not building_id:
            unresolved.append("building")
        if not owner_org_id:
            unresolved.append("owner")
        if not asset_type:
            unresolved.append("asset_type")

        return AlertContext(
            asset_id=asset_id or node.node_id,
            asset_type=str(asset_type) if asset_type else None,
            space_id=space_id,
            building_id=building_id,
            zone_id=zone_id,
            owner_org_id=owner_org_id,
            location_method=location_method or "unavailable",
            location_confidence=location_confidence,
            as_of=as_of.isoformat() if as_of else None,
            evidence_ids=list(dict.fromkeys(evidence)),
            unresolved=unresolved,
        )

    def enrich(self, alert: Alert, *, payload: dict[str, Any] | None = None) -> Alert:
        """就地补充告警上下文与事件载荷中的攻击标签（标签只补齐、不覆盖显式值）。"""

        if alert.context is None:
            alert.context = self.resolve(
                device_uuid=alert.device_uuid, asset_id=alert.asset_id, as_of=alert.created_at,
            )
        if payload:
            labels = _payload_labels(payload)
            if labels["attck_ids"] and not alert.attck_ids:
                alert.attck_ids = labels["attck_ids"]
            if labels["tactic_phases"] and not alert.tactic_phases:
                alert.tactic_phases = labels["tactic_phases"]
            if labels["source"] and alert.label_source is None:
                alert.label_source = labels["source"]
            if labels["confidence"] is not None and alert.label_confidence is None:
                alert.label_confidence = labels["confidence"]
        return alert

    def _neighbors(
        self, node_id: str, rel_types: list[RelationType], *, as_of: datetime | None = None,
    ) -> list[Any]:
        if self.store is None:
            return []
        try:
            edges = self.store.neighbors(node_id, rel_types=rel_types, direction="out", limit=10)
        except Exception:  # noqa: BLE001 - 图谱故障不得阻断检测主流程
            logger.warning("告警上下文图谱查询失败 node=%s rels=%s", node_id, [r.value for r in rel_types], exc_info=True)
            return []
        if as_of is not None:
            edges = [edge for edge in edges
                     if edge.valid_from <= as_of and (edge.valid_to is None or as_of <= edge.valid_to)]
        # 多活跃候选按置信度降序，避免"先写入的旧边"压过更可信的当前边
        return sorted(edges, key=lambda edge: (-float(edge.confidence), edge.edge_id))


def _payload_labels(payload: dict[str, Any]) -> dict[str, Any]:
    """从事件载荷提取攻击标签（Suricata/Wazuh/剧本/导入手工标签均可用）。"""

    raw_techniques = payload.get("attck_ids") or payload.get("mitre_techniques") or payload.get("attack_technique")
    if isinstance(raw_techniques, str):
        techniques = [part.strip() for part in raw_techniques.replace(";", ",").split(",") if part.strip()]
    elif isinstance(raw_techniques, list):
        techniques = [str(item).strip() for item in raw_techniques if str(item).strip()]
    else:
        techniques = []

    from campus_aegis.models.detection import TacticPhase

    raw_tactics = payload.get("tactic_phases") or payload.get("tactics") or payload.get("attack_tactic")
    if isinstance(raw_tactics, str):
        raw_list = [part.strip() for part in raw_tactics.replace(";", ",").split(",") if part.strip()]
    elif isinstance(raw_tactics, list):
        raw_list = [str(item).strip() for item in raw_tactics if str(item).strip()]
    else:
        raw_list = []
    tactics: list[TacticPhase] = []
    for item in raw_list:
        try:
            tactics.append(TacticPhase(item))
        except ValueError:
            continue

    source = payload.get("label_source")
    if source is None and (techniques or tactics):
        source = "event_payload"
    confidence: float | None = None
    if payload.get("label_confidence") is not None:
        try:
            confidence = float(payload["label_confidence"])
        except (TypeError, ValueError):
            confidence = None
    return {"attck_ids": list(dict.fromkeys(techniques)), "tactic_phases": list(dict.fromkeys(tactics)),
            "source": source, "confidence": confidence}
