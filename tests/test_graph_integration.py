"""跨后端真实服务器集成测试（设计方案 §5.2.3：NebulaGraph 主 / Neo4j 可选）。

本文件按后端分段，各段独立门控、互不影响：

- NebulaGraph 段（组件 1）：``AEGIS_TEST_NEBULA_HOSTS``（以及按需的
  ``AEGIS_TEST_NEBULA_USER`` / ``AEGIS_TEST_NEBULA_PASSWORD`` / ``AEGIS_TEST_NEBULA_SPACE``）。
- Neo4j 段（组件 2）：``AEGIS_TEST_NEO4J_URI``（以及按需的
  ``AEGIS_TEST_NEO4J_USER`` / ``AEGIS_TEST_NEO4J_PASSWORD``）。

通用约定
--------
- 真实服务器无法由本仓库启动；未配置对应 env 时测试 **skip**，不伪造服务器结果。
- ``AEGIS_REQUIRE_GRAPH_TESTS=1`` 时，未配置对应 env 视为 **fail**（CI 强制真实集群回归）。
- 驱动缺失时 ``pytest.importorskip`` skip。
- 用例只验证协议/语义（schema 幂等、写入、时序关闭、子图、快照、计数），**不**承诺
  吞吐或 P95 延迟：5000 TPS 边更新 / 3 跳 ≤300ms 必须由真实集群压测单独验证。
"""

from __future__ import annotations

import os
import time
import uuid

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import GraphStoreError
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

GRAPH_TESTS_REQUIRED = os.environ.get("AEGIS_REQUIRE_GRAPH_TESTS") == "1"
NEBULA_HOSTS = os.environ.get("AEGIS_TEST_NEBULA_HOSTS", "").strip()

#: ``CREATE SPACE`` 在真实 NebulaGraph 中异步生效，首次 ``USE`` 需要等待。
_NEBULA_SCHEMA_TIMEOUT_S = 60.0


# ======================================================================================
# NebulaGraph 段（组件 1）
# ======================================================================================
def _require_nebula_target() -> None:
    if NEBULA_HOSTS:
        return
    if GRAPH_TESTS_REQUIRED:
        pytest.fail("AEGIS_REQUIRE_GRAPH_TESTS=1 但未设置 AEGIS_TEST_NEBULA_HOSTS", pytrace=False)
    pytest.skip("未配置 AEGIS_TEST_NEBULA_HOSTS，跳过 NebulaGraph 真实服务器集成测试")


def _ensure_nebula_schema(store) -> None:
    """真实集群上 ``CREATE SPACE`` 异步生效，这里有限等待后重试幂等 DDL。"""

    deadline = time.monotonic() + _NEBULA_SCHEMA_TIMEOUT_S
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            store.ensure_schema()
            return
        except GraphStoreError as exc:  # space 尚未生效时 USE 失败
            last_error = exc
            time.sleep(1.0)
    raise GraphStoreError("NebulaGraph 集成测试等待 schema 生效超时") from last_error


@pytest.fixture(scope="module")
def nebula_store():
    # 环境门控放在用例体内（见 ``_require_nebula_target``），以便
    # AEGIS_REQUIRE_GRAPH_TESTS=1 时报告为 FAILED 而非 fixture ERROR。
    if not NEBULA_HOSTS:
        yield None
        return
    pytest.importorskip("nebula3")
    from campus_aegis.graph.backends.nebula import NebulaGraphStore

    settings = load_settings()
    settings.app.runtime_profile = "local"  # 集成环境不套用生产档 3 graphd/TLS 约束
    settings.graph.backend = "nebula"
    settings.graph.nebula_hosts = NEBULA_HOSTS
    settings.graph.nebula_space = os.environ.get(
        "AEGIS_TEST_NEBULA_SPACE", "campus_aegis_it_" + uuid.uuid4().hex[:12]
    )
    settings.graph.nebula_user = os.environ.get("AEGIS_TEST_NEBULA_USER", "root")
    settings.graph.nebula_password = os.environ.get("AEGIS_TEST_NEBULA_PASSWORD", "")
    store = NebulaGraphStore(settings)
    _ensure_nebula_schema(store)
    try:
        yield store
    finally:
        store.close()


def _nebula_uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _nebula_asset(node_id: str, **props) -> GraphNode:
    return GraphNode(node_id=node_id, label=NodeLabel.ASSET, props=props, source="integration")


def _nebula_edge(
    edge_id: str,
    rel_type: RelationType,
    src_label: NodeLabel,
    src_id: str,
    dst_label: NodeLabel,
    dst_id: str,
    **props,
) -> GraphEdge:
    return GraphEdge(
        edge_id=edge_id,
        rel_type=rel_type,
        src_label=src_label,
        src_id=src_id,
        dst_label=dst_label,
        dst_id=dst_id,
        props=props,
        source="integration",
    )


def test_nebula_ensure_schema_is_idempotent(nebula_store) -> None:
    """schema 已由夹具建立；再次调用必须成功（幂等 IF NOT EXISTS DDL）。"""

    _require_nebula_target()
    nebula_store.ensure_schema()
    nebula_store.ensure_schema()
    assert len(GraphSchema.nodes) == 19
    assert len(GraphSchema.edges) == 26


def test_nebula_node_and_edge_upsert_round_trip_and_counts(nebula_store) -> None:
    _require_nebula_target()
    store = nebula_store
    asset_id, ip_id, edge_id = _nebula_uid("asset"), _nebula_uid("ip"), _nebula_uid("edge")

    assets_before = store.node_count(NodeLabel.ASSET)
    ips_before = store.node_count(NodeLabel.IP_ADDRESS)
    edges_before = store.edge_count(RelationType.ASSIGNED_IP)

    store.upsert_node(_nebula_asset(asset_id, name="integration-camera", port=554))
    store.upsert_node(GraphNode(node_id=ip_id, label=NodeLabel.IP_ADDRESS, props={"ip": "10.66.0.1"}))
    store.upsert_edge(
        _nebula_edge(edge_id, RelationType.ASSIGNED_IP, NodeLabel.ASSET, asset_id, NodeLabel.IP_ADDRESS, ip_id)
    )

    node = store.get_node(NodeLabel.ASSET, asset_id)
    assert node is not None and node.node_id == asset_id
    assert node.props.get("name") == "integration-camera"
    assert node.source == "integration"

    edges = store.neighbors(asset_id, rel_types=[RelationType.ASSIGNED_IP], direction="out", limit=10)
    assert any(edge.edge_id == edge_id and edge.dst_id == ip_id for edge in edges)

    assert store.node_count(NodeLabel.ASSET) == assets_before + 1
    assert store.node_count(NodeLabel.IP_ADDRESS) == ips_before + 1
    assert store.edge_count(RelationType.ASSIGNED_IP) == edges_before + 1


def test_nebula_close_active_edge_closes_only_open_edges(nebula_store) -> None:
    _require_nebula_target()
    store = nebula_store
    asset_id, ip_one, ip_two = _nebula_uid("asset"), _nebula_uid("ip"), _nebula_uid("ip")
    edge_one, edge_two = _nebula_uid("edge"), _nebula_uid("edge")

    store.upsert_node(_nebula_asset(asset_id))
    store.upsert_node(GraphNode(node_id=ip_one, label=NodeLabel.IP_ADDRESS, props={"ip": "10.66.1.1"}))
    store.upsert_node(GraphNode(node_id=ip_two, label=NodeLabel.IP_ADDRESS, props={"ip": "10.66.1.2"}))
    store.upsert_edge(
        _nebula_edge(edge_one, RelationType.ASSIGNED_IP, NodeLabel.ASSET, asset_id, NodeLabel.IP_ADDRESS, ip_one)
    )
    store.upsert_edge(
        _nebula_edge(edge_two, RelationType.ASSIGNED_IP, NodeLabel.ASSET, asset_id, NodeLabel.IP_ADDRESS, ip_two)
    )

    assert store.close_active_edge(RelationType.ASSIGNED_IP, asset_id, NodeLabel.IP_ADDRESS) == 2
    # 幂等：已关闭的边不会再次计入
    assert store.close_active_edge(RelationType.ASSIGNED_IP, asset_id, NodeLabel.IP_ADDRESS) == 0

    edges = store.neighbors(asset_id, rel_types=[RelationType.ASSIGNED_IP], direction="out", limit=10)
    assert {edge.edge_id for edge in edges} == {edge_one, edge_two}
    assert all(edge.valid_to is not None for edge in edges)


def test_nebula_subgraph_two_hops_and_query_ms(nebula_store) -> None:
    _require_nebula_target()
    store = nebula_store
    asset_id, room_id, building_id = _nebula_uid("asset"), _nebula_uid("room"), _nebula_uid("building")

    store.upsert_node(_nebula_asset(asset_id))
    store.upsert_node(GraphNode(node_id=room_id, label=NodeLabel.SPACE, props={"room": "A-101"}))
    store.upsert_node(GraphNode(node_id=building_id, label=NodeLabel.SPACE, props={"building": "A"}))
    store.upsert_edge(
        _nebula_edge(_nebula_uid("edge"), RelationType.LOCATED_AT, NodeLabel.ASSET, asset_id, NodeLabel.SPACE, room_id)
    )
    store.upsert_edge(
        _nebula_edge(_nebula_uid("edge"), RelationType.PART_OF, NodeLabel.SPACE, room_id, NodeLabel.SPACE, building_id)
    )

    subgraph = store.subgraph(asset_id, hops=2)

    assert subgraph.root_id == asset_id and subgraph.hops == 2
    assert {node.node_id for node in subgraph.nodes} == {asset_id, room_id, building_id}
    assert {edge.dst_id for edge in subgraph.edges} == {room_id, building_id}
    # 只记录实测耗时，不宣称 3 跳 P95≤300ms 已达成。
    assert subgraph.query_ms is not None and subgraph.query_ms >= 0


def test_nebula_snapshot_structure_and_tallies(nebula_store) -> None:
    _require_nebula_target()
    store = nebula_store
    asset_id, ip_id = _nebula_uid("asset"), _nebula_uid("ip")
    store.upsert_node(_nebula_asset(asset_id))
    store.upsert_node(GraphNode(node_id=ip_id, label=NodeLabel.IP_ADDRESS, props={"ip": "10.66.2.1"}))
    store.upsert_edge(
        _nebula_edge(_nebula_uid("edge"), RelationType.ASSIGNED_IP, NodeLabel.ASSET, asset_id, NodeLabel.IP_ADDRESS, ip_id)
    )

    snapshot = store.snapshot()

    # 统计式快照：不返回明细列表，计数按标签/关系类型汇总。
    assert set(snapshot) == {
        "backend",
        "node_count",
        "edge_count",
        "by_label",
        "edge_by_type",
        "full",
    }
    assert snapshot["backend"] == "nebula"
    assert snapshot["full"] is False
    assert snapshot["node_count"] == store.node_count()
    assert snapshot["edge_count"] == store.edge_count()
    assert snapshot["by_label"].get("Asset", 0) >= 1
    assert snapshot["edge_by_type"].get("ASSIGNED_IP", 0) >= 1


# ======================================================================================
# Neo4j 段（组件 2）
# ======================================================================================
NEO4J_URI = os.environ.get("AEGIS_TEST_NEO4J_URI", "").strip()


def _require_neo4j_target() -> None:
    if NEO4J_URI:
        return
    if GRAPH_TESTS_REQUIRED:
        pytest.fail("AEGIS_REQUIRE_GRAPH_TESTS=1 但未设置 AEGIS_TEST_NEO4J_URI", pytrace=False)
    pytest.skip("未配置 AEGIS_TEST_NEO4J_URI，跳过 Neo4j 真实服务器集成测试")


@pytest.fixture()
def neo4j_store():
    # 环境门控放在用例体内（见 ``_require_neo4j_target``），以便
    # AEGIS_REQUIRE_GRAPH_TESTS=1 时报告为 FAILED 而非 fixture ERROR。
    if not NEO4J_URI:
        yield None
        return
    pytest.importorskip("neo4j")
    from campus_aegis.graph.backends.neo4j import Neo4jGraphStore

    settings = load_settings()
    settings.app.runtime_profile = "local"
    settings.graph.backend = "neo4j"
    settings.graph.neo4j_uri = NEO4J_URI
    settings.graph.neo4j_user = os.environ.get("AEGIS_TEST_NEO4J_USER") or settings.graph.neo4j_user
    password = os.environ.get("AEGIS_TEST_NEO4J_PASSWORD")
    settings.graph.neo4j_password = settings.graph.neo4j_password if password is None else password
    store = Neo4jGraphStore(settings)
    try:
        yield store
    finally:
        store.close()


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _seed_topology(store) -> tuple[str, str, str, str]:
    """写入 Asset --LOCATED_AT--> Space 与 Asset --OWNED_BY--> Organization。"""

    root_id, space_id, org_id = _unique("asset"), _unique("space"), _unique("org")
    edge_space, edge_org = _unique("located"), _unique("owned")
    store.upsert_many(
        [
            GraphNode(node_id=root_id, label=NodeLabel.ASSET, props={"device_uuid": root_id, "os": "linux"}),
            GraphNode(node_id=space_id, label=NodeLabel.SPACE, props={"room": "304"}),
            GraphNode(node_id=org_id, label=NodeLabel.ORGANIZATION, props={"name": "实验室"}),
        ],
        [
            GraphEdge(
                edge_id=edge_space,
                rel_type=RelationType.LOCATED_AT,
                src_label=NodeLabel.ASSET,
                src_id=root_id,
                dst_label=NodeLabel.SPACE,
                dst_id=space_id,
                confidence=0.8,
                evidence_ids=["ev-integration"],
            ),
            GraphEdge(
                edge_id=edge_org,
                rel_type=RelationType.OWNED_BY,
                src_label=NodeLabel.ASSET,
                src_id=root_id,
                dst_label=NodeLabel.ORGANIZATION,
                dst_id=org_id,
                confidence=0.7,
                evidence_ids=["ev-integration"],
            ),
        ],
    )
    return root_id, space_id, org_id, edge_space


def test_neo4j_ensure_schema_is_idempotent(neo4j_store) -> None:
    _require_neo4j_target()
    neo4j_store.ensure_schema()
    neo4j_store.ensure_schema()


def test_neo4j_upsert_and_close_active_edge(neo4j_store) -> None:
    _require_neo4j_target()
    root_id, _, _, edge_id = _seed_topology(neo4j_store)

    node = neo4j_store.get_node(NodeLabel.ASSET, root_id)
    assert node is not None and node.props["device_uuid"] == root_id
    assert neo4j_store.edge_count(RelationType.LOCATED_AT) >= 1

    assert neo4j_store.close_active_edge(RelationType.LOCATED_AT, root_id, NodeLabel.SPACE) >= 1
    # 已关闭的边不再计入 close_active_edge；重复调用返回 0。
    assert neo4j_store.close_active_edge(RelationType.LOCATED_AT, root_id, NodeLabel.SPACE) == 0

    edges = neo4j_store.neighbors(root_id, rel_types=[RelationType.LOCATED_AT], direction="out")
    assert any(edge.edge_id == edge_id and edge.valid_to is not None for edge in edges)


def test_neo4j_subgraph_two_hops(neo4j_store) -> None:
    _require_neo4j_target()
    root_id, space_id, org_id, _ = _seed_topology(neo4j_store)

    subgraph = neo4j_store.subgraph(root_id, hops=2)

    node_ids = {node.node_id for node in subgraph.nodes}
    assert {root_id, space_id, org_id} <= node_ids
    assert subgraph.query_ms is not None and subgraph.query_ms >= 0
    assert subgraph.hops == 2


def test_neo4j_counts_and_snapshot(neo4j_store) -> None:
    _require_neo4j_target()
    root_id, _, _, _ = _seed_topology(neo4j_store)

    assert neo4j_store.node_count(NodeLabel.ASSET) >= 1
    assert neo4j_store.edge_count() >= 2

    snapshot = neo4j_store.snapshot()
    assert set(snapshot) == {
        "backend", "node_count", "edge_count", "by_label", "edge_by_type", "full",
    }
    assert snapshot["backend"] == "neo4j"
    assert snapshot["node_count"] >= 3 and snapshot["edge_count"] >= 2
    assert snapshot["by_label"].get("Asset", 0) >= 1
    assert snapshot["edge_by_type"].get("LOCATED_AT", 0) >= 1
    assert snapshot["full"] is False
    assert neo4j_store.get_node(NodeLabel.ASSET, root_id) is not None


def test_neo4j_keyset_iterators(neo4j_store) -> None:
    """keyset 分页在真实服务器上的语法/语义验证。"""

    _require_neo4j_target()
    root_id, space_id, org_id, edge_id = _seed_topology(neo4j_store)

    nodes = [node for batch in neo4j_store.iter_nodes(batch_size=2) for node in batch]
    node_ids = {node.node_id for node in nodes}
    assert {root_id, space_id, org_id} <= node_ids

    edges = [edge for batch in neo4j_store.iter_edges(batch_size=2) for edge in batch]
    assert edge_id in {edge.edge_id for edge in edges}
