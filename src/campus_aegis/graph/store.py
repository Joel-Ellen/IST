"""图存储抽象与工厂（设计方案 §5.2.3：NebulaGraph 主，D1 小规模可选 Neo4j）。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ConfigurationError, GraphStoreError, ValidationError
from campus_aegis.models.graph import GraphEdge, GraphNode, GraphQuery, NodeLabel, RelationType, SubGraph

MAX_SUBGRAPH_HOPS: int = 10
"""子图最大跳数：3 跳 ≤300ms 预算（§7.4）下的安全上界，API 与两后端共用。"""

_QUERY_SYNTAX_ERROR_MARKERS: tuple[str, ...] = (
    # 两后端驱动实际使用的语法错误标记：Neo4j 的 CypherSyntaxError 类名、
    # "Invalid input ..."/"Mismatched input ..." 文本，以及 NebulaGraph 的
    # "SyntaxError: syntax error near ..." 文本。
    "syntax",
    "invalid input",
    "mismatched input",
)


def is_query_syntax_error(exc: BaseException) -> bool:
    """判断图查询异常是否由查询语句本身的语法错误引起。

    驱动异常会被后端包装成 ``GraphStoreError``（``raise ... from exc``），因此必须
    沿 ``__cause__`` / ``__context__`` 遍历整条异常链，而不能只看最外层消息。只识别
    语法类标记，连接失败、超时、权限等后端故障仍按 503 处理，不会被误判成客户端 4xx
    （本函数用于把这些语法错误映射为 422）。
    """

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        type_name = type(current).__name__.lower()
        message = str(current).lower()
        if any(marker in type_name or marker in message for marker in _QUERY_SYNTAX_ERROR_MARKERS):
            return True
        current = current.__cause__ or current.__context__
    return False


class GraphStore(ABC):
    """时序知识图谱存储接口。

    所有写入均需带 `confidence` 与 `evidence_ids`；时序边通过 `valid_from/valid_to` 表达历史。

    写入合并语义（规范，memory / sqlite / nebula / neo4j 一致）：同一主键（节点
    ``(label, node_id)``、边 ``edge_id``）重复写入按**合并**而非整条替换处理。
    节点与边均按「已有属性为底、本次输入覆盖同名键」合并 ``props``，并累积
    ``evidence_ids`` 并集（去重、已有证据在前）、更新 ``valid_to`` / ``confidence`` /
    ``source``；边另将 ``valid_from`` 保留为最早值。不同主键（不同 ``edge_id``，
    或不同 ``valid_from`` 的时序边）保留为独立历史记录；时序边更替仍应先关闭旧边
    （见 `close_active_edge`）。
    """

    backend: str = "abstract"

    # -- 写入 -------------------------------------------------------------------------
    @abstractmethod
    def upsert_node(self, node: GraphNode) -> GraphNode: ...

    @abstractmethod
    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        """写入或合并边（按 ``edge_id`` 幂等）。

        同 ``edge_id`` 已存在时执行规范合并语义：``props`` 逐键覆盖、``valid_from``
        保留最早值、``evidence_ids`` 并集去重、``valid_to`` / ``confidence`` /
        ``source`` 采用本次输入、关系类型与端点采用本次输入（与 NebulaGraph/Neo4j
        的读后合并实现一致）。时序边更替应先关闭旧边（见 `close_active_edge`）。
        """

    def upsert_many(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> int:
        """批量写入节点与边，返回提交的条目数（节点数 + 边数，§5.2.3 / §7.4）。

        默认实现逐条调用 `upsert_node` / `upsert_edge`，因此每条记录仍经过各后端的
        单条校验；先写节点再写边，保证边的端点已存在。批量后端（NebulaGraph 的批量
        DML）应覆盖本方法以获得吞吐（峰值 5000 TPS 边更新，§7.4）。

        失败语义：不吞异常也不做部分回滚，任一条目失败立即抛出，已写入的条目保留，
        调用方需以幂等键（`edge_id` / `(label, node_id)`）重放。
        """

        for node in nodes:
            self.upsert_node(node)
        for edge in edges:
            self.upsert_edge(edge)
        return len(nodes) + len(edges)

    @abstractmethod
    def close_active_edge(
        self, rel_type: RelationType, src_id: str, dst_label: NodeLabel, at: datetime | None = None
    ) -> int:
        """关闭某源节点上仍有效的时序边（IP 漂移/漫游场景，§5.2.2）。"""

    # -- 读取 -------------------------------------------------------------------------
    @abstractmethod
    def get_node(self, label: NodeLabel, node_id: str) -> GraphNode | None: ...

    @abstractmethod
    def find_nodes(self, label: NodeLabel | None = None, **props: Any) -> list[GraphNode]: ...

    @staticmethod
    def _validate_batch_size(batch_size: int) -> None:
        if batch_size < 1:
            raise ValidationError(f"batch_size 必须 >= 1: {batch_size}")

    def iter_nodes(
        self, label: NodeLabel | None = None, *, batch_size: int = 500
    ) -> Iterator[list[GraphNode]]:
        """按 keyset 语义分页枚举节点（内存/持久化后端共用契约）。

        语义：
        - 稳定升序：按 ``node_id`` 升序；同一 ``node_id`` 出现在多个标签下时以标签名
          作次级键，保证顺序确定、重复调用一致；
        - 每批 ``1 <= len(batch) <= batch_size``，不会产出空批；
        - ``label=None`` 仅枚举平台标签（``NodeLabel`` 枚举）上的节点，不臆造未知标签。

        默认实现基于 ``find_nodes``，先全量排序再切片：仅作为未覆盖后端的兜底，
        大图会一次性物化全部节点，具备原生分页能力的后端应覆盖本方法。
        """
        self._validate_batch_size(batch_size)
        nodes = sorted(self.find_nodes(label), key=lambda node: (node.node_id, node.label.value))
        for start in range(0, len(nodes), batch_size):
            yield nodes[start:start + batch_size]

    @abstractmethod
    def neighbors(
        self, node_id: str, *, rel_types: list[RelationType] | None = None, direction: str = "both", limit: int = 100
    ) -> list[GraphEdge]: ...

    def iter_edges(self, *, batch_size: int = 500) -> Iterator[list[GraphEdge]]:
        """按 keyset 语义分页枚举全部边（稳定升序 ``edge_id``，每批不超过 ``batch_size``）。

        默认实现基于 ``neighbors`` 兜底：先枚举全部节点，再逐个取 ``direction="out"``
        的邻边并按 ``edge_id`` 去重排序。性能为 O(节点数) 次邻居查询且需要物化全部边，
        仅供未覆盖后端兜底；大型/远程后端应覆盖为原生 edge scan。边的端点均应是
        已存储节点（本接口沿用各后端“边端点必然存在”的既有假设）。
        """
        self._validate_batch_size(batch_size)
        edges: dict[str, GraphEdge] = {}
        for nodes in self.iter_nodes(batch_size=batch_size):
            for node in nodes:
                for edge in self.neighbors(node.node_id, direction="out", limit=2**31 - 1):
                    edges.setdefault(edge.edge_id, edge)
        ordered = [edges[edge_id] for edge_id in sorted(edges)]
        for start in range(0, len(ordered), batch_size):
            yield ordered[start:start + batch_size]

    @abstractmethod
    def subgraph(self, root_id: str, hops: int = 2, *, labels: list[NodeLabel] | None = None) -> SubGraph:
        """N 跳子图（§5.7.1 局部子图通道；3 跳 P95 ≤300ms，§7.4）。"""

    @abstractmethod
    def query(self, query: GraphQuery) -> list[dict[str, Any]]:
        """只读 openCypher 查询（附录 D /api/v1/graph/query，配额控制）。"""

    # -- 统计与快照 --------------------------------------------------------------------
    @abstractmethod
    def node_count(self, label: NodeLabel | None = None) -> int: ...

    @abstractmethod
    def edge_count(self, rel_type: RelationType | None = None) -> int: ...

    @abstractmethod
    def snapshot(self) -> dict[str, Any]:
        """每日图快照（供回归与取证，§5.2.3）。"""


def build_graph_store(settings: Settings) -> GraphStore:
    """按配置构造图存储。

    生产护栏 [P16]：生产档禁止进程内易失的 memory 图（§5.2.3 亿边级图谱）。这里是
    唯一的强制构造点；``PlatformApp`` 的生命周期检查只是提前失败（保证 bootstrap
    在任何服务实例化之前报错），最终仍以本工厂为准。
    """

    backend = settings.graph.backend
    if settings.app.runtime_profile == "production" and backend == "memory":
        raise ConfigurationError(
            "Production profile requires a persistent graph backend (graph.backend=memory is not allowed)"
        )
    if backend == "sqlite":
        from pathlib import Path

        from campus_aegis.graph.backends.sqlite import SqliteGraphStore
        path = Path(settings.graph.sqlite_path).expanduser()
        return SqliteGraphStore(path if path.is_absolute() else settings.config_dir.parent / path)
    if backend == "memory":
        from campus_aegis.graph.backends.memory import InMemoryGraphStore

        return InMemoryGraphStore()
    if backend == "nebula":
        from campus_aegis.graph.backends.nebula import NebulaGraphStore

        return NebulaGraphStore(settings)
    if backend == "neo4j":
        from campus_aegis.graph.backends.neo4j import Neo4jGraphStore

        return Neo4jGraphStore(settings)
    raise GraphStoreError(f"未知图存储后端: {backend}")