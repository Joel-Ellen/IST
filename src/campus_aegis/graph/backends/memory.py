"""内存图存储（框架默认实现，无外部依赖；生产为 NebulaGraph，§5.2.3）。"""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import networkx as nx

from campus_aegis.core.errors import NotImplementedCapabilityError, ValidationError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.graph.store import GraphStore
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType, SubGraph


def _earliest(left: datetime, right: datetime) -> datetime:
    """返回较早的时间；比较时将 naive 时间按 UTC 解释，返回原始对象。"""

    left_key = left if left.tzinfo is not None else left.replace(tzinfo=timezone.utc)
    right_key = right if right.tzinfo is not None else right.replace(tzinfo=timezone.utc)
    return left if left_key <= right_key else right


class InMemoryGraphStore(GraphStore):
    """基于 networkx.MultiDiGraph 的内存时序图谱。

    - 节点属性保存在 `self._nodes[(label, id)]`，图结构保存在 nx 图中以便子图遍历；
    - 边带 `valid_from/valid_to`，历史边保留（不删除），支持时间切片查询；
    - `query()` 不支持 openCypher（生产由 NebulaGraph/Neo4j 承担），抛能力未实现错误。
    """

    backend = "memory"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._nodes: dict[tuple[NodeLabel, str], GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._out: dict[str, list[str]] = defaultdict(list)
        self._in: dict[str, list[str]] = defaultdict(list)
        self._graph = nx.MultiDiGraph()

    # -- 写入 -------------------------------------------------------------------------
    def upsert_node(self, node: GraphNode) -> GraphNode:
        with self._lock:
            key = (node.label, node.node_id)
            existing = self._nodes.get(key)
            if existing:
                merged = existing.model_copy(deep=True)
                merged.props.update(node.props)
                merged.valid_to = node.valid_to
                merged.confidence = node.confidence
                for ev in node.evidence_ids:
                    if ev not in merged.evidence_ids:
                        merged.evidence_ids.append(ev)
                merged.source = node.source
                self._nodes[key] = merged
                node = merged
            else:
                self._nodes[key] = node
            self._graph.add_node(node.node_id, label=node.label.value)
            return node

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        GraphSchema.validate_edge(edge.rel_type, edge.src_label, edge.dst_label, edge.props)
        with self._lock:
            existing = self._edges.get(edge.edge_id)
            if existing is not None:
                # 规范合并语义（与 upsert_node / Nebula / Neo4j 对齐）：同 edge_id
                # 重复写入是合并而非整条替换，避免丢失历史属性与证据。
                merged = existing.model_copy(deep=True)
                merged.rel_type = edge.rel_type
                merged.src_label = edge.src_label
                merged.src_id = edge.src_id
                merged.dst_label = edge.dst_label
                merged.dst_id = edge.dst_id
                merged.props = {**dict(existing.props), **dict(edge.props)}
                merged.valid_from = _earliest(existing.valid_from, edge.valid_from)
                merged.valid_to = edge.valid_to
                merged.confidence = edge.confidence
                merged.source = edge.source
                for evidence_id in edge.evidence_ids:
                    if evidence_id not in merged.evidence_ids:
                        merged.evidence_ids.append(evidence_id)
                if (existing.src_id, existing.dst_id) != (merged.src_id, merged.dst_id):
                    self._unindex_edge(existing)
                edge = merged
            self._edges[edge.edge_id] = edge
            if edge.edge_id not in self._out[edge.src_id]:
                self._out[edge.src_id].append(edge.edge_id)
            if edge.edge_id not in self._in[edge.dst_id]:
                self._in[edge.dst_id].append(edge.edge_id)
            self._graph.add_edge(
                edge.src_id,
                edge.dst_id,
                key=edge.edge_id,
                rel=edge.rel_type.value,
                valid_from=edge.valid_from,
                valid_to=edge.valid_to,
                confidence=edge.confidence,
            )
            return edge

    def _unindex_edge(self, edge: GraphEdge) -> None:
        """端点变化时移除旧邻接索引，避免 ``neighbors`` 通过旧端点读到该边。"""

        outgoing = self._out.get(edge.src_id)
        if outgoing and edge.edge_id in outgoing:
            outgoing.remove(edge.edge_id)
        incoming = self._in.get(edge.dst_id)
        if incoming and edge.edge_id in incoming:
            incoming.remove(edge.edge_id)
        if self._graph.has_edge(edge.src_id, edge.dst_id, key=edge.edge_id):
            self._graph.remove_edge(edge.src_id, edge.dst_id, key=edge.edge_id)

    def close_active_edge(
        self, rel_type: RelationType, src_id: str, dst_label: NodeLabel, at: datetime | None = None
    ) -> int:
        moment = at or utcnow()
        closed = 0
        with self._lock:
            for edge_id in list(self._out.get(src_id, [])):
                edge = self._edges.get(edge_id)
                if not edge or edge.rel_type != rel_type or edge.dst_label != dst_label:
                    continue
                if edge.valid_to is None:
                    edge.close(moment)
                    closed += 1
        return closed

    # -- 读取 -------------------------------------------------------------------------
    def get_node(self, label: NodeLabel, node_id: str) -> GraphNode | None:
        with self._lock:
            return self._nodes.get((label, node_id))

    def find_nodes(self, label: NodeLabel | None = None, **props: Any) -> list[GraphNode]:
        with self._lock:
            candidates = [n for (lbl, _), n in self._nodes.items() if label is None or lbl == label]

        def _match(node: GraphNode) -> bool:
            return all(node.props.get(key) == value for key, value in props.items())

        return [n for n in candidates if _match(n)]

    def iter_nodes(
        self, label: NodeLabel | None = None, *, batch_size: int = 500
    ) -> Iterator[list[GraphNode]]:
        """内部字典按 ``(node_id, label)`` 稳定排序后切片；每批不超过 ``batch_size``。"""

        self._validate_batch_size(batch_size)
        with self._lock:
            nodes = sorted(
                (node for (lbl, _), node in self._nodes.items() if label is None or lbl == label),
                key=lambda node: (node.node_id, node.label.value),
            )
        for start in range(0, len(nodes), batch_size):
            yield nodes[start:start + batch_size]

    def iter_edges(self, *, batch_size: int = 500) -> Iterator[list[GraphEdge]]:
        """内部边字典按 ``edge_id`` 稳定排序后切片；每批不超过 ``batch_size``。"""

        self._validate_batch_size(batch_size)
        with self._lock:
            edges = [self._edges[edge_id] for edge_id in sorted(self._edges)]
        for start in range(0, len(edges), batch_size):
            yield edges[start:start + batch_size]

    def neighbors(
        self, node_id: str, *, rel_types: list[RelationType] | None = None, direction: str = "both", limit: int = 100
    ) -> list[GraphEdge]:
        if direction not in {"in", "out", "both"}:
            raise ValidationError(f"非法方向: {direction}")
        ids: list[str] = []
        with self._lock:
            if direction in {"out", "both"}:
                ids += self._out.get(node_id, [])
            if direction in {"in", "both"}:
                ids += self._in.get(node_id, [])
            edges = [self._edges[i] for i in dict.fromkeys(ids) if i in self._edges]
        if rel_types:
            allowed = set(rel_types)
            edges = [e for e in edges if e.rel_type in allowed]
        return edges[:limit]

    def subgraph(self, root_id: str, hops: int = 2, *, labels: list[NodeLabel] | None = None) -> SubGraph:
        started = utcnow()
        import time

        t0 = time.perf_counter()
        with self._lock:
            if root_id not in self._graph:
                return SubGraph(root_id=root_id, hops=hops, extracted_at=started)
            visited: set[str] = {root_id}
            frontier = [root_id]
            collected_edges: dict[str, GraphEdge] = {}
            for _ in range(max(0, hops)):
                next_frontier: list[str] = []
                for node_id in frontier:
                    for edge in self.neighbors(node_id, direction="both", limit=10000):
                        collected_edges[edge.edge_id] = edge
                        for candidate in (edge.src_id, edge.dst_id):
                            if candidate not in visited:
                                visited.add(candidate)
                                next_frontier.append(candidate)
                frontier = next_frontier
                if not frontier:
                    break
            nodes: list[GraphNode] = []
            for (label, node_id), node in self._nodes.items():
                if node_id in visited and (labels is None or label in labels):
                    nodes.append(node)
            node_ids = {n.node_id for n in nodes}
            edges = [e for e in collected_edges.values() if e.src_id in node_ids and e.dst_id in node_ids]
        query_ms = (time.perf_counter() - t0) * 1000
        return SubGraph(root_id=root_id, hops=hops, nodes=nodes, edges=edges, extracted_at=started, query_ms=round(query_ms, 3))

    def query(self, query: GraphQuery) -> list[dict[str, Any]]:
        raise NotImplementedCapabilityError("InMemoryGraphStore.query(openCypher)", "§5.2.3 / 附录 D")

    # -- 统计与快照 --------------------------------------------------------------------
    def node_count(self, label: NodeLabel | None = None) -> int:
        with self._lock:
            if label is None:
                return len(self._nodes)
            return sum(1 for (lbl, _) in self._nodes if lbl == label)

    def edge_count(self, rel_type: RelationType | None = None) -> int:
        with self._lock:
            if rel_type is None:
                return len(self._edges)
            return sum(1 for e in self._edges.values() if e.rel_type == rel_type)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            by_label: dict[str, int] = defaultdict(int)
            for (label, _) in self._nodes:
                by_label[label.value] += 1
            by_rel: dict[str, int] = defaultdict(int)
            active = 0
            for edge in self._edges.values():
                by_rel[edge.rel_type.value] += 1
                if edge.valid_to is None:
                    active += 1
            return {
                "backend": self.backend,
                "nodes": len(self._nodes),
                "edges": len(self._edges),
                "active_edges": active,
                "closed_edges": len(self._edges) - active,
                "by_label": dict(sorted(by_label.items())),
                "by_relation": dict(sorted(by_rel.items())),
                "taken_at": utcnow().isoformat(),
            }