"""Persistent jobs: migrations, leases, retries, process execution and API contracts."""
import os
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from campus_aegis.api.app import create_app
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, ValidationError
from campus_aegis.models.graph import GraphNode, NodeLabel
from campus_aegis.platform.container import build_container
from campus_aegis.platform.database import migrate
from campus_aegis.platform.jobs import JobStore


def test_migration_checksum_and_failed_migration_rollback(tmp_path):
    path = tmp_path / "schema.sqlite3"
    versions = [["CREATE TABLE records(id TEXT)"]]
    migrate(path, "test", versions)
    migrate(path, "test", versions)
    with pytest.raises(ConfigurationError, match="checksum"):
        migrate(path, "test", [["CREATE TABLE records(id INTEGER)"]])
    with pytest.raises(sqlite3.OperationalError):
        migrate(path, "test", versions + [["CREATE TABLE partial(id TEXT)", "invalid sql"]])
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 1
        assert db.execute("SELECT name FROM sqlite_master WHERE name='partial'").fetchone() is None


def test_concurrent_claim_lease_fencing_and_retry_exhaustion(tmp_path):
    path = tmp_path / "jobs.sqlite3"
    store = JobStore(path)
    job = store.submit("identifications.reconcile", {}, actor="scout", max_attempts=2)
    now = time.time()
    def claim(_):
        return JobStore(path).claim(lease_s=10, now=now)
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = [item for item in pool.map(claim, range(8)) if item]
    assert len(claims) == 1
    old_token = claims[0][1]
    second, token = store.claim(lease_s=10, now=now+11)
    assert second["attempts"] == 2
    assert store.finish(job["id"], old_token, result={}) is False
    store.claim(lease_s=10, now=now+22)
    assert store.get(job["id"])["state"] == "failed"
    assert store.finish(job["id"], token, result={}) is False


def test_idempotency_retry_and_cancellation(tmp_path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    job = store.submit("identifications.reconcile", {}, actor="scout", request_key="key")
    assert store.submit("identifications.reconcile", {}, actor="scout", request_key="key")["id"] == job["id"]
    with pytest.raises(ValidationError):
        store.submit("asset.identify", {}, actor="scout", request_key="key")
    _, token = store.claim(lease_s=60)
    assert store.finish(job["id"], token, error="temporary", retry_delay_s=0)
    assert store.get(job["id"])["state"] == "queued"
    assert store.cancel(job["id"])["state"] == "cancelled"
    assert store.claim(lease_s=60) is None


def test_api_submission_and_independent_worker_process(tmp_path):
    settings = load_settings()
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    settings.fingerprint.identification_store_path = str(tmp_path / "history.sqlite3")
    settings.jobs.database_path = str(tmp_path / "jobs.sqlite3")
    settings.fingerprint.model_path = None
    settings.fingerprint.zeroshot_enabled = False
    container = build_container(settings)
    container.get("graph_store").upsert_node(GraphNode(node_id="asset", label=NodeLabel.ASSET))
    with TestClient(create_app(settings=settings, container=container)) as api:
        response = api.post("/api/v1/jobs", headers={"Idempotency-Key": "submit"}, json={"kind": "asset.identify", "payload": {"device_uuid": "asset", "observation": {"sessions": [{"dst_port": 65001}]}, "evidence_ids": ["collector-record"]}})
        assert response.status_code == 202, response.text
        job = response.json()
        assert job["state"] == "queued"
        env = {**os.environ, "AEGIS__GRAPH__BACKEND": "sqlite", "AEGIS__GRAPH__SQLITE_PATH": settings.graph.sqlite_path,
               "AEGIS__FINGERPRINT__IDENTIFICATION_STORE_PATH": settings.fingerprint.identification_store_path,
               "AEGIS__FINGERPRINT__ZEROSHOT_ENABLED": "false", "AEGIS__JOBS__DATABASE_PATH": settings.jobs.database_path}
        process = subprocess.run([sys.executable, "-m", "campus_aegis.worker", "--once"], env=env, capture_output=True, timeout=30)
        assert process.returncode == 0, process.stderr.decode(errors="replace")
        completed = api.get(f"/api/v1/jobs/{job['id']}").json()
        assert completed["state"] == "succeeded", completed
        assert completed["result"]["input_evidence_ids"] == ["collector-record"]
        assert container.get("graph_store").get_node(NodeLabel.ASSET, "asset").props["identification_id"] == completed["result"]["id"]
        assert JobStore.from_settings(settings).get(job["id"])["state"] == "succeeded"


def test_adopt_existing_identification_history_without_data_loss(tmp_path):
    from campus_aegis.fingerprint.identification import IdentificationService
    settings = load_settings()
    path = tmp_path / "legacy.sqlite3"
    settings.fingerprint.identification_store_path = str(path)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE decisions (id TEXT PRIMARY KEY, device TEXT NOT NULL, observed_at TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute("INSERT INTO decisions VALUES ('old','asset','2026-01-01','{}')")
    IdentificationService(build_container(settings))
    IdentificationService(build_container(settings))
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1
        assert db.execute("SELECT applied FROM projections WHERE id='old'").fetchone()[0] == 0
        from campus_aegis.fingerprint.identification import IDENTIFICATION_MIGRATIONS
        assert db.execute("SELECT COUNT(*) FROM schema_migrations WHERE namespace='identification'").fetchone()[0] == len(IDENTIFICATION_MIGRATIONS)
