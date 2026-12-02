"""知识图谱 Schema、内存后端、CDC 与实体锚定（§5.2 / 附录 A）。"""

from __future__ import annotations

from datetime import timedelta

import pytest

from campus_aegis.core.constants import GRAPH_ENTITY_COUNT, GRAPH_RELATION_COUNT
from campus_aegis.core.errors import ValidationError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.graph.anchoring import EntityAnchor
from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.graph.backends.sqlite import SqliteGraphStore
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType


def test_schema_counts() -> None:
    counts = GraphSchema.validate_counts()
    assert counts["entity_count"] == GRAPH_ENTITY_COUNT
    assert counts["relation_count"] == GRAPH_RELATION_COUNT
    assert counts["entity_ok"] and counts["relation_ok"]
    # 附录 A 标题写 18 实体，正文表格枚举 19 类（含 AgentTask）→ 以枚举为准并留档勘误
    assert counts["entity_count"] == 19
    assert counts["relation_count"] == 26


def test_schema_rejects_invalid_endpoints() -> None:
    with pytest.raises(ValidationError):
        GraphSchema.validate_edge(RelationType.LOCATED_AT, NodeLabel.ALERT, NodeLabel.SPACE, {})


def test_schema_requires_props() -> None:
    with pytest.raises(ValidationError):
        GraphSchema.validate_edge(RelationType.MAPS_TO, NodeLabel.ALERT, NodeLabel.TECHNIQUE, {})
    GraphSchema.validate_edge(RelationType.MAPS_TO, NodeLabel.ALERT, NodeLabel.TECHNIQUE, {"method": "rule_tag"})


def test_temporal_ip_edges_and_history(container) -> None:
    store = container.get("graph_store")
    anchor = EntityAnchor(store)
    uuid = anchor.anchor(mac="aa:bb:cc:11:22:33", account_8021x="u1").device_uuid
    store.upsert_node(GraphNode(node_id=uuid, label=NodeLabel.ASSET, props={"device_uuid": uuid}))

    t0 = utcnow()
    anchor.assign_ip(uuid, "10.0.0.10", at=t0)
    anchor.assign_ip(uuid, "10.0.0.11", at=t0 + timedelta(hours=1))
    anchor.assign_ip(uuid, "10.0.0.11", at=t0 + timedelta(hours=2))  # 幂等：不新建边

    history = anchor.ip_history(uuid)
    assert len(history) == 2
    assert history[0]["ip"] == "10.0.0.11"
    closed = [h for h in history if h["valid_to"]]
    assert len(closed) == 1 and closed[0]["ip"] == "10.0.0.10"
    assert store.edge_count(RelationType.ASSIGNED_IP) == 2


def test_upsert_edge_merges_by_edge_id(tmp_path) -> None:
    """同 edge_id 重复写入按规范合并，而非整条替换（memory 与 sqlite 一致）。"""

    stores = (InMemoryGraphStore(), SqliteGraphStore(tmp_path / "merge.sqlite3"))
    for store in stores:
        first = GraphEdge(
            edge_id="e-merge",
            rel_type=RelationType.LOCATED_AT,
            src_label=NodeLabel.ASSET,
            src_id="u-1",
            dst_label=NodeLabel.SPACE,
            dst_id="sp-1",
            props={"floor": 3, "room": "304"},
            valid_from=utcnow(),
            confidence=0.5,
            evidence_ids=["ev-1"],
            source="first",
        )
        second = first.model_copy(deep=True)
        second.props = {"room": "305", "camera": True}
        second.valid_from = first.valid_from - timedelta(hours=1)
        second.valid_to = first.valid_from
        second.confidence = 0.9
        second.evidence_ids = ["ev-1", "ev-2"]
        second.source = "second"

        store.upsert_edge(first)
        merged = store.upsert_edge(second)

        assert merged.props == {"floor": 3, "room": "305", "camera": True}
        assert merged.valid_from == second.valid_from  # 保留最早
        assert merged.valid_to == second.valid_to
        assert merged.confidence == 0.9
        assert merged.source == "second"
        assert merged.evidence_ids == ["ev-1", "ev-2"]  # 并集去重、已有在前
        assert store.edge_count() == 1
        assert [edge.edge_id for edge in store.neighbors("u-1", direction="out")] == ["e-merge"]


def test_subgraph_two_hops(container) -> None:
    store = container.get("graph_store")
    store.upsert_node(GraphNode(node_id="u-1", label=NodeLabel.ASSET, props={"name": "cam"}))
    store.upsert_node(GraphNode(node_id="sp-1", label=NodeLabel.SPACE, props={"room": "304"}))
    store.upsert_node(GraphNode(node_id="org-1", label=NodeLabel.ORGANIZATION, props={"name": "实验室"}))
    store.upsert_edge(GraphEdge(edge_id="e1", rel_type=RelationType.LOCATED_AT, src_label=NodeLabel.ASSET, src_id="u-1", dst_label=NodeLabel.SPACE, dst_id="sp-1"))
    store.upsert_edge(GraphEdge(edge_id="e2", rel_type=RelationType.OWNED_BY, src_label=NodeLabel.ASSET, src_id="u-1", dst_label=NodeLabel.ORGANIZATION, dst_id="org-1"))
    sub = store.subgraph("u-1", hops=2)
    assert {n.node_id for n in sub.nodes} == {"u-1", "sp-1", "org-1"}
    assert len(sub.edges) == 2
    assert "LOCATED_AT" in sub.to_prompt_context()


def test_cdc_writes_topology_from_events(container) -> None:
    from campus_aegis.core.events import EventBusTopic, EventType, make_event

    cdc = container.get("graph_cdc")
    cdc.start()
    container.get("event_bus").publish(
        make_event(
            EventBusTopic.RAW_INGEST,
            EventType.IDENTITY_BINDING,
            {"raw": {"mac": "aa:bb:cc:dd:ee:01", "account": "2021009999", "nas_port": "sw-b/Gi0/3"}},
            source="test",
        )
    )
    container.get("event_bus").publish(
        make_event(
            EventBusTopic.RAW_INGEST,
            EventType.TOPOLOGY_CHANGE,
            {"raw": {"mac": "aa:bb:cc:dd:ee:01", "assigned_ip": "10.9.9.9", "switch_id": "sw-b", "port": "Gi0/3"}},
            source="test",
        )
    )
    stats = cdc.stats()
    assert stats["handled"] >= 2 and stats["errors"] == 0
    store = container.get("graph_store")
    assert store.node_count(NodeLabel.ACCOUNT) >= 1
    assert store.edge_count(RelationType.BOUND_TO) >= 1
    assert store.edge_count(RelationType.ASSIGNED_IP) >= 1