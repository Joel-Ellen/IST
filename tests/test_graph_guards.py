"""Production graph guardrail and ``GraphStore.upsert_many`` default contract (§5.2.3 / §7.4).

The guardrail is configuration-level: a production profile must not run the process-local
memory graph.  Real graph servers are never contacted here:

* memory-profile guard tests stop before any service is instantiated;
* sqlite/nebula/neo4j cases inject a fake ``graph_store`` (and a stub masking gateway,
  because production masking has its own independent guardrail) so ``bootstrap``/``start``
  exercise the application path without opening a database or a driver connection.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ConfigurationError, ValidationError
from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.graph.backends.sqlite import SqliteGraphStore
from campus_aegis.graph.store import MAX_SUBGRAPH_HOPS, GraphStore, build_graph_store
from campus_aegis.ingestion.governance.masking import StubMaskingGateway
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType
from campus_aegis.platform.app import PlatformApp
from campus_aegis.platform.container import build_container

PERSISTENT_BACKENDS = ["sqlite", "nebula", "neo4j"]


def _production_settings(backend: str) -> Settings:
    """Isolated settings (no YAML/env pickup) for the production profile."""

    return Settings.model_validate(
        {
            "app": {"runtime_profile": "production", "env": "prod"},
            "graph": {"backend": backend},
        }
    )


class _FakeGraphStore:
    """Stand-in so production bootstrap/start never opens a real graph connection."""

    backend = "fake"

    def close(self) -> None:
        pass


# -- production guardrail -------------------------------------------------------------
def test_production_profile_rejects_memory_graph_on_bootstrap() -> None:
    app = PlatformApp(container=build_container(_production_settings("memory")))

    with pytest.raises(ConfigurationError, match="persistent graph backend"):
        app.bootstrap()


def test_production_profile_rejects_memory_graph_on_start() -> None:
    app = PlatformApp(container=build_container(_production_settings("memory")))

    with pytest.raises(ConfigurationError, match="persistent graph backend"):
        app.start()
    assert app.health()["started"] is False


@pytest.mark.parametrize("backend", PERSISTENT_BACKENDS)
def test_production_persistent_graph_backend_passes_guardrail(backend: str) -> None:
    """sqlite/nebula/neo4j settings must not trip the memory-only guardrail.

    The real stores are replaced by a fake instance: the guardrail inspects
    ``settings.graph.backend`` only, so this proves the application path without
    network access (nebula/neo4j) or on-disk state (sqlite).
    """

    container = build_container(_production_settings(backend))
    container.register_instance("graph_store", _FakeGraphStore())
    # production masking has its own guardrail (presidio); stub it to isolate this test
    container.register_instance("masking_gateway", StubMaskingGateway())
    app = PlatformApp(container=container)

    assert app.bootstrap() is app
    app.start()
    try:
        assert container.get("graph_store").backend == "fake"
        assert app.settings.graph.backend == backend
    finally:
        app.stop()


# -- GraphStore.upsert_many default implementation ------------------------------------
def _sample_graph() -> tuple[list[GraphNode], list[GraphEdge]]:
    nodes = [
        GraphNode(
            node_id="asset-1",
            label=NodeLabel.ASSET,
            props={"type": "camera", "vendor": "acme"},
            confidence=0.9,
            evidence_ids=["ev-1"],
        ),
        GraphNode(
            node_id="space-1",
            label=NodeLabel.SPACE,
            props={"room": "304", "building": "lib"},
            confidence=0.8,
            evidence_ids=["ev-2"],
        ),
        GraphNode(
            node_id="org-1",
            label=NodeLabel.ORGANIZATION,
            props={"name": "lab"},
            confidence=0.7,
            evidence_ids=["ev-3"],
        ),
    ]
    edges = [
        GraphEdge(
            edge_id="e-located",
            rel_type=RelationType.LOCATED_AT,
            src_label=NodeLabel.ASSET,
            src_id="asset-1",
            dst_label=NodeLabel.SPACE,
            dst_id="space-1",
            confidence=0.92,
            evidence_ids=["ev-1"],
        ),
        GraphEdge(
            edge_id="e-owned",
            rel_type=RelationType.OWNED_BY,
            src_label=NodeLabel.ASSET,
            src_id="asset-1",
            dst_label=NodeLabel.ORGANIZATION,
            dst_id="org-1",
            confidence=0.75,
            evidence_ids=["ev-3"],
        ),
    ]
    return nodes, edges


def _snapshot_without_timestamp(store: InMemoryGraphStore) -> dict:
    snapshot = store.snapshot()
    snapshot.pop("taken_at")
    return snapshot


def test_upsert_many_matches_sequential_writes_and_returns_count() -> None:
    nodes, edges = _sample_graph()
    batched = InMemoryGraphStore()
    sequential = InMemoryGraphStore()

    written = batched.upsert_many(nodes, edges)
    for node in nodes:
        sequential.upsert_node(node)
    for edge in edges:
        sequential.upsert_edge(edge)

    assert written == len(nodes) + len(edges) == 5
    assert _snapshot_without_timestamp(batched) == _snapshot_without_timestamp(sequential)
    batched_edges = sorted(
        (e.model_dump(mode="json") for e in batched.neighbors("asset-1", direction="out")), key=lambda e: e["edge_id"]
    )
    sequential_edges = sorted(
        (e.model_dump(mode="json") for e in sequential.neighbors("asset-1", direction="out")),
        key=lambda e: e["edge_id"],
    )
    assert batched_edges == sequential_edges
    for node in nodes:
        assert batched.get_node(node.label, node.node_id).model_dump(mode="json") == node.model_dump(mode="json")


def test_upsert_many_writes_all_nodes_before_edges() -> None:
    nodes, edges = _sample_graph()
    store = InMemoryGraphStore()
    calls: list[tuple[str, str]] = []
    original_node, original_edge = store.upsert_node, store.upsert_edge

    def node_spy(node: GraphNode) -> GraphNode:
        calls.append(("node", node.node_id))
        return original_node(node)

    def edge_spy(edge: GraphEdge) -> GraphEdge:
        calls.append(("edge", edge.edge_id))
        return original_edge(edge)

    store.upsert_node = node_spy
    store.upsert_edge = edge_spy

    assert store.upsert_many(nodes, edges) == 5
    assert calls == [
        ("node", "asset-1"),
        ("node", "space-1"),
        ("node", "org-1"),
        ("edge", "e-located"),
        ("edge", "e-owned"),
    ]


def test_upsert_many_empty_input_is_noop() -> None:
    store = InMemoryGraphStore()

    assert store.upsert_many([], []) == 0
    assert store.node_count() == 0
    assert store.edge_count() == 0


def test_upsert_many_fails_fast_on_invalid_edge_without_rollback() -> None:
    """Default semantics: schema failure propagates; earlier entries stay (idempotent replay)."""

    nodes, edges = _sample_graph()
    invalid = edges[0].model_copy(update={"dst_label": NodeLabel.ACCOUNT, "dst_id": "acct-1"})
    store = InMemoryGraphStore()

    with pytest.raises(ValidationError):
        store.upsert_many(nodes, [invalid])

    assert store.node_count() == 3
    assert store.edge_count() == 0


# -- build_graph_store production guardrail [P16] -------------------------------------
def test_build_graph_store_rejects_memory_graph_in_production() -> None:
    with pytest.raises(ConfigurationError, match="persistent graph backend"):
        build_graph_store(_production_settings("memory"))


def test_build_graph_store_allows_memory_graph_in_local_profile() -> None:
    settings = Settings.model_validate({"graph": {"backend": "memory"}})

    assert build_graph_store(settings).backend == "memory"


# -- lifecycle: health degradation / rollback / resource release [R14/R18/R19/P20] ----
class _BrokenStatsGraphStore(_FakeGraphStore):
    """Health must degrade rather than fail the probe when graph stats raise."""

    backend = "broken"

    def node_count(self) -> int:
        raise RuntimeError("graph offline")

    def edge_count(self) -> int:
        return 0


class _CloseSpy:
    backend = "spy"

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    def node_count(self) -> int:
        return 0

    def edge_count(self) -> int:
        return 0


class _StartFailingCdc:
    def __init__(self) -> None:
        self.stopped = False

    def start(self) -> None:
        raise RuntimeError("cdc start boom")

    def stop(self) -> None:
        self.stopped = True


class _StopFailingCdc:
    def start(self) -> None:
        pass

    def stop(self) -> None:
        raise RuntimeError("cdc stop boom")


class _BusSpy:
    backend = "memory"

    def __init__(self) -> None:
        self.stopped = False

    def start(self) -> None:
        pass

    def stop(self) -> None:
        self.stopped = True

    def stats(self) -> dict[str, int]:
        return {}


def test_health_degrades_when_graph_stats_fail() -> None:
    container = build_container(Settings.model_validate({"app": {"runtime_profile": "local"}}))
    container.register_instance("graph_store", _BrokenStatsGraphStore())
    app = PlatformApp(container=container)

    graph = app.health()["graph"]

    assert graph["backend"] == "broken"
    assert "graph offline" in graph["error"]


def test_health_endpoint_returns_200_when_graph_stats_fail() -> None:
    container = build_container(Settings.model_validate({"api": {"auth_mode": "disabled"}}))
    container.register_instance("graph_store", _BrokenStatsGraphStore())

    with TestClient(create_app(container=container)) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert "graph offline" in response.json()["graph"]["error"]


def test_start_rolls_back_cdc_and_bus_when_cdc_start_fails() -> None:
    container = build_container(Settings.model_validate({"app": {"runtime_profile": "local"}}))
    cdc, bus = _StartFailingCdc(), _BusSpy()
    container.register_instance("graph_cdc", cdc)
    container.register_instance("event_bus", bus)
    app = PlatformApp(container=container)

    with pytest.raises(RuntimeError, match="cdc start boom"):
        app.start()

    assert cdc.stopped is True
    assert bus.stopped is True
    assert app.health()["started"] is False


def test_stop_resets_started_even_when_shutdown_raises() -> None:
    container = build_container(Settings.model_validate({"app": {"runtime_profile": "local"}}))
    container.register_instance("graph_cdc", _StopFailingCdc())
    app = PlatformApp(container=container).bootstrap()
    app.start()

    with pytest.raises(RuntimeError, match="cdc stop boom"):
        app.stop()

    assert app.health()["started"] is False


def test_stop_without_start_releases_resources() -> None:
    container = build_container(Settings.model_validate({"app": {"runtime_profile": "local"}}))
    spy = _CloseSpy()
    container.register_instance("graph_store", spy)
    app = PlatformApp(container=container).bootstrap()
    assert app.health()["started"] is False

    app.stop()

    assert spy.closed is True


# -- hops boundary (API contract) -----------------------------------------------------
@pytest.mark.parametrize("hops", [0, MAX_SUBGRAPH_HOPS + 1])
def test_graph_query_rejects_hops_outside_bounds(api_client, hops: int) -> None:
    response = api_client.post("/api/v1/graph/query", json={"root_id": "u-unknown", "hops": hops})

    assert response.status_code == 422


def test_graph_query_accepts_max_hops(api_client) -> None:
    response = api_client.post("/api/v1/graph/query", json={"root_id": "u-unknown", "hops": MAX_SUBGRAPH_HOPS})

    assert response.status_code == 200
    assert response.json()["mode"] == "subgraph"


# -- iter_nodes / iter_edges: ABC fallback vs memory vs sqlite ------------------------
class _AbcFallbackStore(InMemoryGraphStore):
    """Re-expose the ABC default implementations that a not-yet-covered backend gets."""

    def iter_nodes(self, label=None, *, batch_size=500):
        yield from GraphStore.iter_nodes(self, label, batch_size=batch_size)

    def iter_edges(self, *, batch_size=500):
        yield from GraphStore.iter_edges(self, batch_size=batch_size)


def _seed_iter_graph(store: GraphStore) -> None:
    for index in range(5):
        store.upsert_node(GraphNode(node_id=f"asset-{index}", label=NodeLabel.ASSET))
    store.upsert_node(GraphNode(node_id="org-1", label=NodeLabel.ORGANIZATION))
    store.upsert_node(GraphNode(node_id="space-1", label=NodeLabel.SPACE))
    for index in range(5):
        store.upsert_edge(
            GraphEdge(
                edge_id=f"e-{index:02d}",
                rel_type=RelationType.LOCATED_AT,
                src_label=NodeLabel.ASSET,
                src_id=f"asset-{index}",
                dst_label=NodeLabel.SPACE,
                dst_id="space-1",
            )
        )
    for index in range(3):
        store.upsert_edge(
            GraphEdge(
                edge_id=f"o-{index:02d}",
                rel_type=RelationType.OWNED_BY,
                src_label=NodeLabel.ASSET,
                src_id=f"asset-{index}",
                dst_label=NodeLabel.ORGANIZATION,
                dst_id="org-1",
            )
        )


def _paged(store: GraphStore, batch_size: int = 3) -> tuple[list, list, list, list]:
    node_batches = list(store.iter_nodes(batch_size=batch_size))
    edge_batches = list(store.iter_edges(batch_size=batch_size))
    return (
        [[node.node_id for node in batch] for batch in node_batches],
        [len(batch) for batch in node_batches],
        [[edge.edge_id for edge in batch] for batch in edge_batches],
        [len(batch) for batch in edge_batches],
    )


def test_iterators_match_between_abc_fallback_memory_and_sqlite(tmp_path) -> None:
    stores = {
        "abc": _AbcFallbackStore(),
        "memory": InMemoryGraphStore(),
        "sqlite": SqliteGraphStore(tmp_path / "graph.sqlite3"),
    }
    for store in stores.values():
        _seed_iter_graph(store)

    expected = (
        [["asset-0", "asset-1", "asset-2"], ["asset-3", "asset-4", "org-1"], ["space-1"]],
        [3, 3, 1],
        [["e-00", "e-01", "e-02"], ["e-03", "e-04", "o-00"], ["o-01", "o-02"]],
        [3, 3, 2],
    )
    results = {name: _paged(store) for name, store in stores.items()}
    assert results == {name: expected for name in stores}

    for store in stores.values():
        assets = list(store.iter_nodes(NodeLabel.ASSET, batch_size=2))
        assert [[node.node_id for node in batch] for batch in assets] == [
            ["asset-0", "asset-1"],
            ["asset-2", "asset-3"],
            ["asset-4"],
        ]
        assert all(0 < len(batch) <= 2 for batch in assets)


@pytest.mark.parametrize("make_store", [lambda _path: InMemoryGraphStore(), SqliteGraphStore])
def test_iterators_reject_non_positive_batch_size(tmp_path, make_store) -> None:
    store = make_store(tmp_path / "batch.sqlite3")

    with pytest.raises(ValidationError):
        next(store.iter_nodes(batch_size=0))
    with pytest.raises(ValidationError):
        next(store.iter_edges(batch_size=0))
