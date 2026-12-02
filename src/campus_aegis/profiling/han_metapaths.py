"""HAN 三元路径归属/位置联合推理（设计方案 §5.3，M2 ≥90%）。

三条元路径：
  1) 物理拓扑：Asset → AccessSwitchPort(LLDP/SNMP) → PatchPanel → Room/Building
     （无线：服务 AP + 相邻 3 AP 的 RSSI 三边测量定楼层区域）
  2) 身份共现：Asset → SubNet/VLAN → Co-located_Terminal(802.1X 实名) → Faculty/ResearchGroup
  3) 业务访问：Asset → Communicates_With → Internal_Git/NAS/Lab_Server → Department_Owner

框架阶段：元路径抽取（图遍历）可运行；HAN 注意力聚合为占位（输出启发式 TOP-3 候选）。
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.graph import NodeLabel, RelationType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.graph.store import GraphStore
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class Metapath(str, Enum):
    PHYSICAL_TOPOLOGY = "physical_topology"
    IDENTITY_COOCCURRENCE = "identity_cooccurrence"
    BUSINESS_ACCESS = "business_access"


#: 元路径 → (关系, 方向) 序列（图遍历骨架，方向 in/out/both）
METAPATH_HOPS: dict[Metapath, list[tuple[RelationType, str]]] = {
    # Asset → SwitchPort → Space(room) → Space(building)
    Metapath.PHYSICAL_TOPOLOGY: [
        (RelationType.CONNECTS_VIA, "out"),
        (RelationType.LOCATED_AT, "out"),
        (RelationType.PART_OF, "out"),
    ],
    # Asset → Account(802.1X 实名) → Person → Organization
    Metapath.IDENTITY_COOCCURRENCE: [
        (RelationType.BOUND_TO, "out"),
        (RelationType.AUTHENTICATED_BY, "out"),
        (RelationType.MEMBER_OF, "out"),
    ],
    # Asset ↔ 同房间/业务对端 Asset → Organization（对端为已备案资产，归属已知）
    Metapath.BUSINESS_ACCESS: [
        (RelationType.COMMUNICATES_WITH, "both"),
        (RelationType.OWNED_BY, "out"),
    ],
}


#: 元路径可靠性权重（归属：802.1X 实名 > 业务共现；位置：物理拓扑）
METAPATH_RELIABILITY: dict[Metapath, float] = {
    Metapath.PHYSICAL_TOPOLOGY: 1.0,
    Metapath.IDENTITY_COOCCURRENCE: 1.0,
    Metapath.BUSINESS_ACCESS: 0.55,
}


@dataclass(slots=True)
class PathRecord:
    """一条元路径实例（保留边与证据，供置信度与可解释性使用）。"""

    path: list[str]
    edge_ids: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    min_confidence: float = 1.0


class MetapathCandidate(AegisModel):
    """归属/位置候选（输出 TOP-3 与置信度）。"""

    metapath: Metapath
    target_label: NodeLabel
    target_id: str
    score: float = 0.0
    support: int = 0  # 命中路径条数（独立证据强度）
    path: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class HanInferenceResult(AegisModel):
    device_uuid: str
    owner_candidates: list[MetapathCandidate] = Field(default_factory=list)
    location_candidates: list[MetapathCandidate] = Field(default_factory=list)
    confidence: float = 0.0
    owner_margin: float | None = None
    location_margin: float | None = None
    ambiguous: bool = False
    method: str = "han_metapath_v2"
    needs_confirmation: bool = True


class HanMetapathReasoner:
    """HAN 元路径推理器。"""

    def __init__(self, container: ServiceContainer | None = None, store: GraphStore | None = None) -> None:
        self.container = container
        self.store = store or (container.get("graph_store") if container else None)

    # -- 元路径抽取 -------------------------------------------------------------------
    def extract_path_records(self, device_uuid: str, metapath: Metapath, *, max_hops: int = 3) -> list[PathRecord]:
        """按 (关系, 方向) 序列做受限 BFS，保留边、证据与最小边置信度。"""

        if self.store is None:
            return []
        hops = METAPATH_HOPS[metapath][:max_hops]
        collected: list[PathRecord] = []
        frontier: list[PathRecord] = [PathRecord(path=[device_uuid])]
        for rel, direction in hops:
            nxt: list[PathRecord] = []
            for record in frontier:
                for edge in self.store.neighbors(record.path[-1], rel_types=[rel], direction=direction, limit=50):
                    step = edge.dst_id if direction != "in" else edge.src_id
                    if direction == "both":
                        step = edge.dst_id if edge.src_id == record.path[-1] else edge.src_id
                    if step in record.path:  # 防环
                        continue
                    extended = PathRecord(
                        path=[*record.path, step],
                        edge_ids=[*record.edge_ids, edge.edge_id],
                        evidence_ids=[*record.evidence_ids,
                                      *[str(item) for item in (edge.evidence_ids or [])],
                                      f"graph:edge:{edge.edge_id}"],
                        min_confidence=min(record.min_confidence, float(edge.confidence)),
                    )
                    nxt.append(extended)
                    collected.append(extended)
            frontier = nxt
            if not frontier:
                break
        return collected

    def extract_paths(self, device_uuid: str, metapath: Metapath, *, max_hops: int = 3) -> list[list[str]]:
        """兼容接口：只返回路径节点序列。"""

        return [record.path for record in self.extract_path_records(device_uuid, metapath, max_hops=max_hops)]

    # -- 推理 -------------------------------------------------------------------------
    def infer(self, device_uuid: str, *, top_k: int = 3) -> HanInferenceResult:
        """输出 TOP-3 归属与位置候选。

        评分模型（v2，可解释、无训练依赖）：
        - 路径得分 = 元路径可靠性 × 1/跳数 × 最小边置信度（越具体、越可信越高）；
        - 同一目标的多条独立路径按 noisy-OR 聚合，命中条数计入 ``support``；
        - 归属优先使用 802.1X 实名路径，但保留冲突候选与 margin；
        - 置信度经 ``1-exp(-3*support_score)`` 校准，ambiguous 或 <0.9 转人工确认。
        """

        owner: dict[str, MetapathCandidate] = {}
        location: dict[str, MetapathCandidate] = {}
        owner_combo: dict[str, float] = {}
        location_combo: dict[str, float] = {}
        identity_support: dict[str, int] = {}

        for metapath in Metapath:
            reliability = METAPATH_RELIABILITY[metapath]
            for record in self.extract_path_records(device_uuid, metapath):
                path = record.path
                if len(path) < 2:
                    continue
                target = path[-1]
                label = self._resolve_label(target)
                if label is None or label == NodeLabel.PERSON:
                    continue  # 中间节点（SwitchPort/Account 等）不作为归属或位置结论
                hops = max(1, len(path) - 1)
                score = reliability * (1.0 / hops) * max(0.1, record.min_confidence)
                bucket = location if label == NodeLabel.SPACE else owner
                combo = location_combo if label == NodeLabel.SPACE else owner_combo
                combo[target] = 1.0 - (1.0 - combo.get(target, 0.0)) * (1.0 - min(0.99, score))
                if label == NodeLabel.ORGANIZATION and metapath == Metapath.IDENTITY_COOCCURRENCE:
                    identity_support[target] = identity_support.get(target, 0) + 1
                key = f"{label.value}:{target}"
                candidate = bucket.get(key)
                if candidate is None:
                    candidate = MetapathCandidate(
                        metapath=metapath, target_label=label, target_id=target,
                        path=path, evidence_ids=list(dict.fromkeys(record.evidence_ids)),
                    )
                    bucket[key] = candidate
                candidate.support += 1
                candidate.score = round(combo[target], 4)
                candidate.evidence_ids = list(dict.fromkeys([*candidate.evidence_ids, *record.evidence_ids]))
                if len(path) < len(candidate.path):
                    candidate.path = path
                    candidate.metapath = metapath

        owners = sorted(
            owner.values(),
            key=lambda c: (-identity_support.get(c.target_id, 0), -c.score, len(c.path), c.target_id),
        )[:top_k]
        locations = sorted(location.values(), key=lambda c: (-c.score, len(c.path), c.target_id))[:top_k]
        owner_margin = _margin([c.score for c in owners])
        location_margin = _margin([c.score for c in locations])
        ambiguous = (owner_margin is not None and owner_margin < 0.15) or (
            location_margin is not None and location_margin < 0.15
        )
        top_score = max([c.score for c in owners + locations], default=0.0)
        # 置信度校准：单条具体路径 ≈0.63，多路径一致证据可越过 0.9 人工确认阈值
        confidence = round(1.0 - math.exp(-3.0 * top_score), 4) if top_score > 0 else 0.0
        result = HanInferenceResult(
            device_uuid=device_uuid,
            owner_candidates=owners,
            location_candidates=locations,
            confidence=confidence,
            owner_margin=owner_margin,
            location_margin=location_margin,
            ambiguous=ambiguous,
            needs_confirmation=confidence < 0.9 or ambiguous,
        )
        logger.debug(
            "HAN 推理 %s → owner=%d location=%d conf=%.3f ambiguous=%s support=%d",
            device_uuid, len(owners), len(locations), confidence, ambiguous,
            sum(c.support for c in owners + locations),
        )
        return result

    #: 可作为推理结论的节点标签（其余为中间跳，如 SwitchPort / Account）
    CONCLUSION_LABELS: tuple[NodeLabel, ...] = (NodeLabel.SPACE, NodeLabel.ORGANIZATION, NodeLabel.PERSON)

    def _resolve_label(self, node_id: str) -> NodeLabel | None:
        """在图存储中解析节点标签（用于把中间跳与结论节点区分开）。"""

        if self.store is None:
            return NodeLabel.ORGANIZATION
        for label in self.CONCLUSION_LABELS:
            if self.store.get_node(label, node_id) is not None:
                return label
        return None

    def rssi_trilateration(self, ap_rssi: dict[str, float], ap_positions: dict[str, tuple[float, float, float]]) -> dict[str, Any]:
        """无线 RSSI 三边测量定楼层区域（§5.3）。

        TODO(§5.3): 路径损耗模型标定 + 加权最小二乘；框架阶段返回输入回显与占位结论。
        """

        return {
            "status": "not_implemented",
            "design_ref": "§5.3 物理拓扑元路径（无线）",
            "ap_count": len(ap_rssi),
            "known_positions": len(ap_positions),
        }


def _margin(scores: list[float]) -> float | None:
    """TOP-1 相对 TOP-2 的证据优势（(s1-s2)/s1）；单候选或零分返回 None。"""

    if len(scores) < 2 or scores[0] <= 0:
        return None
    return round((scores[0] - scores[1]) / scores[0], 4)