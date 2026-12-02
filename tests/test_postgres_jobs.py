"""Real PostgreSQL contract checks; require an explicitly provided isolated test DSN."""
import os
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote
from uuid import uuid4

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, ValidationError
from campus_aegis.platform.database import connect, migrate
from campus_aegis.platform.jobs import JobStore


@pytest.fixture
def postgres_url():
    base = os.getenv("AEGIS_TEST_POSTGRES_DSN")
    if not base and os.getenv("AEGIS_REQUIRE_POSTGRES_TESTS") == "1":
        pytest.fail("PostgreSQL integration is mandatory but AEGIS_TEST_POSTGRES_DSN is missing")
    if not base:
        pytest.skip("AEGIS_TEST_POSTGRES_DSN is not configured")
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql
    schema = "aegis_test_" + uuid4().hex
    with psycopg.connect(base, autocommit=True) as db:
        db.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    url = base + ("&" if "?" in base else "?") + "options=" + quote("-csearch_path=" + schema)
    try:
        yield url
    finally:
        with psycopg.connect(base, autocommit=True) as db:
            db.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_postgres_concurrent_idempotency_and_fencing(postgres_url):
    store = JobStore(postgres_url)
    def submit(_):
        return JobStore(postgres_url).submit("identifications.reconcile", {}, actor="scout", request_key="same", max_attempts=2)["id"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(submit, range(8)))
    assert len(set(ids)) == 1
    with pytest.raises(ValidationError):
        store.submit("asset.identify", {}, actor="scout", request_key="same")
    now = time.time()
    def claim(_):
        return JobStore(postgres_url).claim(lease_s=10, now=now)
    with ThreadPoolExecutor(max_workers=4) as pool:
        claimed = [r for r in pool.map(claim, range(8)) if r]
    assert len(claimed) == 1
    _, old_token = claimed[0]
    second, token = store.claim(lease_s=10, now=now+11)
    assert second["attempts"] == 2
    assert store.finish(ids[0], old_token, result={}) is False
    assert store.finish(ids[0], token, result={"completed": True})
    assert JobStore(postgres_url).get(ids[0])["state"] == "succeeded"


def test_postgres_transactional_migration_and_float_precision(postgres_url):
    version = [["CREATE TABLE precision_probe(t REAL)"]]
    migrate(postgres_url, "probe", version)
    stamp = time.time() + 0.123456
    with connect(postgres_url) as db:
        db.execute("INSERT INTO precision_probe VALUES (?)", (stamp,))
    with connect(postgres_url) as db:
        assert db.execute("SELECT t FROM precision_probe").fetchone()[0] == stamp
    with pytest.raises(ConfigurationError, match="checksum"):
        migrate(postgres_url, "probe", [["CREATE TABLE precision_probe(t TEXT)"]])
    import psycopg
    with pytest.raises(psycopg.Error):
        migrate(postgres_url, "probe", version + [["CREATE TABLE partial(t TEXT)", "invalid sql"]])
    with connect(postgres_url) as db:
        assert db.execute("SELECT to_regclass('partial') AS found").fetchone()["found"] is None


def test_configured_dsn_is_redacted():
    settings = load_settings()
    settings.jobs.database_url = "postgresql://user:secret@localhost/db"
    assert "secret" not in str(settings.to_redacted_dict()["jobs"])


def test_store_factory_uses_configured_postgres(postgres_url):
    settings = load_settings()
    settings.jobs.database_url = postgres_url
    job = JobStore.from_settings(settings).submit("identifications.reconcile", {}, actor="scout")
    assert JobStore.from_settings(settings).get(job["id"])["state"] == "queued"


def test_connection_errors_do_not_echo_credentials(monkeypatch):
    psycopg = pytest.importorskip("psycopg")
    def unavailable(*args, **kwargs):
        raise psycopg.OperationalError("credential-bearing driver details")
    monkeypatch.setattr(psycopg, "connect", unavailable)
    with pytest.raises(ConfigurationError) as error, connect("postgresql://user:secret@localhost/db"):
        pass
    assert "secret" not in str(error.value)
    assert "driver details" not in str(error.value)


def test_business_database_identification_job_and_failure_recovery(postgres_url, tmp_path, monkeypatch):
    from campus_aegis.core.errors import GraphStoreError
    from campus_aegis.fingerprint.identification import IdentificationService
    from campus_aegis.fingerprint.modalities import Observation
    from campus_aegis.models.graph import GraphNode, NodeLabel
    from campus_aegis.platform.container import build_container
    from campus_aegis.worker import run_once
    settings = load_settings()
    settings.storage.business_database_url = postgres_url
    settings.jobs.database_url = None
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    settings.fingerprint.model_path = None
    settings.fingerprint.zeroshot_enabled = False
    container = build_container(settings)
    graph = container.get("graph_store")
    graph.upsert_node(GraphNode(node_id="device", label=NodeLabel.ASSET))
    original = graph.upsert_node
    def fail(_):
        raise RuntimeError("offline")
    monkeypatch.setattr(graph, "upsert_node", fail)
    service = IdentificationService(container)
    observation = Observation(sessions=[{"dst_port": 65001}])
    with pytest.raises(GraphStoreError):
        service.identify("device", observation, ["source"], idempotency_key="request")
    assert service.history("device")["count"] == 1
    monkeypatch.setattr(graph, "upsert_node", original)
    store = JobStore.from_settings(settings)
    job = store.submit("identifications.reconcile", {"limit": 100}, actor="scout")
    assert run_once(container, store)
    assert store.get(job["id"])["state"] == "succeeded"
    fresh = IdentificationService(build_container(settings))
    replay = fresh.identify("device", observation, ["source"], idempotency_key="request")
    assert fresh.history("device")["count"] == 1
    assert graph.get_node(NodeLabel.ASSET, "device").props["identification_id"] == replay["id"]
    settings.storage.business_database_url = "postgresql://user:secret@localhost/db"
    assert "secret" not in str(settings.to_redacted_dict()["storage"])


def test_sqlite_history_import_is_repeatable_and_read_only(postgres_url, tmp_path):
    import json
    import sqlite3

    from campus_aegis.platform.history_import import import_history
    source = tmp_path / "history.sqlite3"
    payload = {"id": "decision", "device_uuid": "device", "result": {"asset_type": None}}
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE decisions(id TEXT PRIMARY KEY,device TEXT,observed_at TEXT,payload TEXT)")
        db.execute("INSERT INTO decisions VALUES (?,?,?,?)", ("decision", "device", "2026-01-01", json.dumps(payload)))
    before = source.read_bytes()
    assert import_history(source, postgres_url)["inserted"] == 1
    assert import_history(source, postgres_url)["already_present"] == 1
    assert source.read_bytes() == before
    with connect(postgres_url) as db:
        assert db.execute("SELECT applied FROM projections WHERE id=?", ("decision",)).fetchone()[0] == 0
    with sqlite3.connect(source) as db:
        db.execute("INSERT INTO decisions VALUES (?,?,?,?)", ("new-first", "device", "2025-01-01", json.dumps({"id":"new-first","device_uuid":"device"})))
        db.execute("UPDATE decisions SET payload=? WHERE id=?", (json.dumps({**payload,"changed":True}), "decision"))
    with pytest.raises(ValidationError, match="conflicts"):
        import_history(source, postgres_url)
    with connect(postgres_url) as db:
        assert db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1


def test_postgres_durable_audit_contract(postgres_url):
    from test_database_audit import audit_contract
    audit_contract(postgres_url)


def test_postgres_user_session_persistence_and_revocation(postgres_url):
    from campus_aegis.api.sessions import SessionStore
    settings=load_settings()
    settings.storage.business_database_url=postgres_url
    store=SessionStore(settings)
    store.create_user("operator","test-password-only-123","scout")
    token=store.login("operator","test-password-only-123")
    assert SessionStore(settings).resolve(token)["role"]=="scout"
    SessionStore(settings).revoke(token)
    assert store.resolve(token) is None


def test_postgres_confirmation_and_history_import(postgres_url, tmp_path):
    from campus_aegis.fingerprint.identification import IdentificationService
    from campus_aegis.fingerprint.modalities import Observation
    from campus_aegis.platform.container import build_container
    from campus_aegis.platform.history_import import import_history
    from test_backend_closure import setup_container
    from test_identification_confirmation import confirm, revise, revision_contract
    container, settings = setup_container(tmp_path)
    source = IdentificationService(container)
    decision = source.identify("device", Observation(sessions=[{"dst_port": 65001}]), ["source"])
    review = revision_contract(source, decision)
    import_history(source.path, postgres_url)
    import_history(source.path, postgres_url)
    settings.storage.business_database_url = postgres_url
    target = IdentificationService(build_container(settings))
    confirm(target, decision)
    assert target.history("device")["decisions"][0]["human_confirmation"] == review
    revoked = revise(target, decision, review, operation="revoke", key="postgres-revoke")
    assert target.history("device")["decisions"][0]["human_confirmation"] is None
    assert revise(target, decision, review, operation="revoke", key="postgres-revoke") == revoked
    # Divergent source branches are rejected transactionally, not merged silently.
    revise(source, decision, review, key="sqlite-branch")
    with pytest.raises(ValidationError, match="conflicts"):
        import_history(source.path, postgres_url)
    assert target.history("device")["decisions"][0]["human_review_head"] == revoked


def test_postgres_evidence_contract(postgres_url):
    from campus_aegis.platform.container import build_container
    from test_evidence_store import evidence_contract
    settings = load_settings()
    settings.storage.business_database_url = postgres_url
    evidence_contract(build_container(settings).get("evidence_store"))


def test_postgres_outbox_contract(postgres_url):
    from campus_aegis.platform.container import build_container
    from test_evidence_outbox import outbox_contract
    settings = load_settings()
    settings.storage.business_database_url = postgres_url
    outbox_contract(build_container(settings).get("evidence_store"))


def test_postgres_consumer_inbox_nested_transactions(postgres_url):
    from test_kafka_bus import inbox_contract
    settings = load_settings()
    settings.storage.business_database_url = postgres_url
    inbox_contract(settings)
