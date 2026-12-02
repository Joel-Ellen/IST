"""Authorization enforcement, durable graph and retry/reconciliation integration."""
import hashlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import GraphStoreError, ValidationError
from campus_aegis.fingerprint.identification import IdentificationService
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.graph.anchoring import EntityAnchor
from campus_aegis.graph.backends.sqlite import SqliteGraphStore
from campus_aegis.models.graph import GraphNode, NodeLabel, RelationType
from campus_aegis.platform.container import build_container


def test_persistent_graph_merges_concurrent_writers_and_temporal_edges(tmp_path):
    path = tmp_path / "graph.sqlite3"
    def write(index):
        SqliteGraphStore(path).upsert_node(GraphNode(node_id=f"device-{index}", label=NodeLabel.ASSET))
    # Initialize schema before concurrent writes.
    store = SqliteGraphStore(path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(write, range(12)))
    assert SqliteGraphStore(path).node_count() == 12
    anchor = EntityAnchor(store)
    anchor.assign_ip("device-0", "10.0.0.1")
    anchor.assign_ip("device-0", "10.0.0.2")
    reopened = SqliteGraphStore(path)
    assert reopened.edge_count(RelationType.ASSIGNED_IP) == 2
    assert reopened.snapshot()["closed_edges"] == 1
    assert reopened.subgraph("device-0").edges


def setup_container(tmp_path):
    settings = load_settings()
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    settings.fingerprint.identification_store_path = str(tmp_path / "history.sqlite3")
    settings.fingerprint.model_path = None
    settings.fingerprint.zeroshot_enabled = False
    container = build_container(settings)
    container.get("graph_store").upsert_node(GraphNode(node_id="device", label=NodeLabel.ASSET))
    return container, settings


def test_failed_projection_retries_without_duplicate_decision(tmp_path, monkeypatch):
    container, settings = setup_container(tmp_path)
    service = IdentificationService(container)
    store = container.get("graph_store")
    original = store.upsert_node
    def fail(_):
        raise RuntimeError("graph offline")
    monkeypatch.setattr(store, "upsert_node", fail)
    observation = Observation(sessions=[{"dst_port": 65001}])
    with pytest.raises(GraphStoreError):
        service.identify("device", observation, ["record"], idempotency_key="same-request")
    assert service.history("device")["count"] == 1
    monkeypatch.setattr(store, "upsert_node", original)
    fresh = IdentificationService(build_container(settings))
    assert fresh.reconcile()["processed"] == 1
    first = fresh.identify("device", observation, ["record"], idempotency_key="same-request")
    assert fresh.history("device")["count"] == 1
    with pytest.raises(ValidationError, match="different input"):
        fresh.identify("device", Observation(sessions=[{"dst_port": 65002}]), ["record"], idempotency_key="same-request")
    newer = fresh.identify("device", observation, ["new-record"], idempotency_key="new-request")
    fresh.identify("device", observation, ["record"], idempotency_key="same-request")
    assert store.get_node(NodeLabel.ASSET, "device").props["identification_id"] == newer["id"] != first["id"]


def test_api_authentication_and_default_deny(tmp_path):
    container, settings = setup_container(tmp_path)
    settings.api.auth_mode = "token"
    settings.api.token_principals = {hashlib.sha256(b"scout-secret").hexdigest(): "scout",
                                     hashlib.sha256(b"sentinel-secret").hexdigest(): "sentinel"}
    with TestClient(create_app(settings=settings, container=container)) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/assets", headers={"x-agent-role": "scout"}).status_code == 401
        denied = {"Authorization": "Bearer sentinel-secret", "x-agent-role": "scout"}
        assert client.get("/api/v1/assets", headers=denied).status_code == 403
        allowed = {"Authorization": "Bearer scout-secret"}
        assert client.get("/api/v1/assets", headers=allowed).status_code == 200
        assert client.post("/api/v1/graph/query", headers=allowed, json={"root_id": "device"}).status_code == 200
        body = {"observation": {"sessions": [{"dst_port": 65001}]}, "evidence_ids": ["record"]}
        allowed["Idempotency-Key"] = "request-1"
        a = client.post("/api/v1/assets/device/identify", headers=allowed, json=body)
        b = client.post("/api/v1/assets/device/identify", headers=allowed, json=body)
        assert a.status_code == b.status_code == 200
        assert a.json()["id"] == b.json()["id"]
        assert client.get("/api/v1/assets/device/identifications", headers=allowed).json()["count"] == 1


def test_concurrent_idempotency_keeps_single_decision(tmp_path):
    container, _ = setup_container(tmp_path)
    def identify(_):
        return IdentificationService(container).identify("device", Observation(sessions=[{"dst_port": 65001}]),
                                                         ["record"], idempotency_key="concurrent")["id"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(identify, range(8)))
    assert len(set(ids)) == 1
    assert IdentificationService(container).history("device")["count"] == 1


def test_production_cannot_disable_authentication(tmp_path):
    from campus_aegis.core.errors import ConfigurationError
    container, settings = setup_container(tmp_path)
    settings.app.runtime_profile = "production"
    settings.api.auth_mode = "disabled"
    with pytest.raises(ConfigurationError, match="requires authenticated"):
        create_app(settings=settings, container=container)
