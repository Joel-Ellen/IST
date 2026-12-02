"""局部子图通道（设计方案 §5.7.1 Local Graph Retrieval）。

告警触发时以受涉资产为中心提取 2 跳拓扑子图（含楼宇房间、责任人、关联 CVE、
近期门禁刷卡记录、KAIROS 异常攻击链边），序列化为结构化图上下文。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.logging import get_logger
from campus_aegis.models.graph import NodeLabel, SubGraph

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.graph.store import GraphStore

logger = get_logger(__name__)

#: 富化时关注的邻居标签（§5.7.1）
ENRICH_LABELS: tuple[NodeLabel, ...] = (
    NodeLabel.SPACE,
    NodeLabel.SWITCH_PORT,
    NodeLabel.ORGANIZATION,
    NodeLabel.PERSON,
    NodeLabel.ACCOUNT,
    NodeLabel.VULNERABILITY,
    NodeLabel.SECURITY_ZONE,
    NodeLabel.ALERT,
    NodeLabel.INCIDENT,
    NodeLabel.TECHNIQUE,
)


class LocalGraphRetriever:
    """局部子图检索器。"""

    def __init__(self, store: GraphStore | None = None, *, hops: int = 2) -> None:
        self.store = store
        self.hops = hops

    def retrieve(self, root_id: str, *, hops: int | None = None, labels: list[NodeLabel] | None = None) -> dict[str, Any]:
        if self.store is None:
            return {"root_id": root_id, "status": "no_graph_store", "context": ""}
        sub: SubGraph = self.store.subgraph(root_id, hops=hops or self.hops, labels=labels)
        return {
            "root_id": root_id,
            "hops": hops or self.hops,
            "node_count": len(sub.nodes),
            "edge_count": len(sub.edges),
            "query_ms": sub.query_ms,
            "context": sub.to_prompt_context(),
            "labels": sorted({n.label.value for n in sub.nodes}),
        }

    def enrich_alert(self, root_id: str) -> dict[str, Any]:
        """告警富化（房间/责任人/CVE/门禁记录，§6.6）。"""

        return self.retrieve(root_id, labels=list(ENRICH_LABELS))