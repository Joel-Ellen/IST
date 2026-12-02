"""Validate ClickHouse audit digest replication and discrepancy detection."""
import json
import os
import subprocess
import sys
import time
import tempfile
from pathlib import Path

from pydantic import SecretStr

from campus_aegis.compliance.audit.chain import build_audit_chain
from campus_aegis.compliance.audit.clickhouse import ClickHouseAuditReplica
from campus_aegis.core.config import load_settings
from campus_aegis.models.audit import AuditCategory
from campus_aegis.platform.jobs import JobStore
from campus_aegis.worker import enqueue_daily_audit_reconciliation

with tempfile.TemporaryDirectory() as directory:
    settings = load_settings(use_env=False)
    settings.compliance.audit_backend = "immudb"
    settings.compliance.audit_database_path = str(Path(directory) / "audit.sqlite3")
    settings.compliance.immudb_addr = "immudb:3322"
    settings.compliance.immudb_client_path = Path("/usr/local/bin/immuclient")
    settings.compliance.immudb_state_dir = Path(directory) / "client"
    settings.compliance.immudb_username = "immudb"
    settings.compliance.immudb_password = SecretStr("immudb")
    chain = build_audit_chain(settings)
    count = int(os.environ.get("IST_AUDIT_SMOKE_COUNT", "2"))
    started = time.monotonic()
    for index in range(count):
        chain.append(category=next(iter(AuditCategory)), actor="ist-lab", action=f"replica.smoke.{index}")
    if count == 2:
        assert chain.verify_integrity()["anchor_verified"]
    records = chain.records() if count == 2 else []
    replica = ClickHouseAuditReplica("http://clickhouse:8123", username="ist_audit",
                                      password=os.environ["IST_CLICKHOUSE_PASSWORD"])
    replica.provision()
    replica.replicate(records[:1])
    env = dict(os.environ)
    env.update(AEGIS__APP__RUNTIME_PROFILE="local")
    for key, value in vars(settings.compliance).items():
        if key.startswith("immudb_") or key in {"audit_backend", "audit_database_path"}:
            env["AEGIS__COMPLIANCE__" + key.upper()] = str(value.get_secret_value() if isinstance(value, SecretStr) else value)
    env.update(AEGIS__COMPLIANCE__AUDIT_CLICKHOUSE_ENDPOINT="http://clickhouse:8123",
               AEGIS__COMPLIANCE__AUDIT_CLICKHOUSE_USERNAME="ist_audit",
               AEGIS__COMPLIANCE__AUDIT_CLICKHOUSE_PASSWORD=os.environ["IST_CLICKHOUSE_PASSWORD"])

    def cli(expected_status, *args):
        call = subprocess.run([sys.executable, "-m", "campus_aegis.cli", "reconcile-audit", *args],
                              env=env, capture_output=True, text=True, timeout=45)
        assert call.returncode == expected_status, call.stderr
        return json.loads(call.stdout)

    if count == 2:
        assert cli(1)["missing"] == [records[1].record_id]
        synchronized = cli(0, "--sync")
        assert synchronized["consistent"] and synchronized["replica_count"] == 2
        assert cli(0, "--sync")["consistent"]
    settings.compliance.audit_clickhouse_endpoint = "http://clickhouse:8123"
    settings.jobs.database_path = str(Path(directory) / "jobs.sqlite3")
    env.update(AEGIS__JOBS__DATABASE_PATH=settings.jobs.database_path,
               AEGIS__GRAPH__BACKEND="sqlite", AEGIS__GRAPH__SQLITE_PATH=str(Path(directory) / "graph.sqlite3"))
    store = JobStore.from_settings(settings)
    now = time.time()
    job_id = enqueue_daily_audit_reconciliation(settings, store, now)
    assert job_id and enqueue_daily_audit_reconciliation(settings, store, now) == job_id
    subprocess.run([sys.executable, "-m", "campus_aegis.worker", "--once"],
                   env=env, capture_output=True, check=True, timeout=240)
    job = store.get(job_id)
    assert job["state"] == "succeeded" and job["result"]["consistent"], job
    if count != 2:
        assert job["result"]["primary_count"] == count and job["result"]["replica_count"] == count
        print(json.dumps({"worker_job_succeeded": True, "records": count, "consistent": True,
                          "elapsed_seconds": round(time.monotonic() - started, 3)}))
        sys.exit(0)
    replica._query("INSERT INTO aegis_audit_replica FORMAT JSONEachRow",
                   rows=json.dumps({"record_id": records[0].record_id, "digest": "0" * 64}) + "\n")
    divergence = cli(1)
    assert divergence["mismatched"] == [records[0].record_id] and not divergence["consistent"]
    print(json.dumps({"source_anchors_verified": True, "primary_records": 2,
                      "missing_detected": True, "retry_consistent": True, "conflicting_digest_detected": True, "worker_job_succeeded": True, "daily_enqueue_deduplicated": True}))
