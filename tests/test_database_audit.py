"""Durable audit chain integrity and cleanup regressions."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from campus_aegis.compliance.audit.chain import build_audit_chain
from campus_aegis.compliance.audit.database import DatabaseAuditChain
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import AuditChainError, ConfigurationError
from campus_aegis.platform.database import connect


def audit_contract(target):
    DatabaseAuditChain(target)
    def append(index):
        return DatabaseAuditChain(target).append(category="api_access", actor="collector", action=f"read-{index}")
    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(append, range(12)))
    reopened = DatabaseAuditChain(target)
    assert reopened.stats()["records"] == 12
    assert reopened.verify_integrity()["consistent"]
    assert reopened.proof(records[0].record_id).verified
    assert len(reopened.records(limit=3, category="api_access")) == 3
    assert reopened.records(category="tool_invocation") == []
    with connect(target) as db:
        row = db.execute("SELECT payload FROM audit_records WHERE position=0").fetchone()
        raw = json.loads(row[0])
        raw["severity"] = "critical"
        db.execute("UPDATE audit_records SET payload=? WHERE position=0", (json.dumps(raw),))
    assert reopened.verify_integrity()["consistent"] is False
    with pytest.raises(AuditChainError):
        reopened.proof(records[0].record_id)


def test_database_audit_concurrency_and_payload_tampering(tmp_path):
    audit_contract(tmp_path / "audit.sqlite3")


def test_truncated_tail_blocks_append(tmp_path):
    path = tmp_path / "audit.sqlite3"
    chain = DatabaseAuditChain(path)
    for _ in range(2):
        chain.append(category="api_access", actor="collector", action="read")
    with connect(path) as db:
        db.execute("DELETE FROM audit_records WHERE position=1")
    assert chain.verify_integrity()["consistent"] is False
    with pytest.raises(AuditChainError):
        chain.append(category="api_access", actor="collector", action="read")


def test_configured_database_factory_and_unconfigured_immudb(tmp_path):
    settings = load_settings()
    settings.compliance.audit_backend = "database"
    settings.compliance.audit_database_path = str(tmp_path / "audit.sqlite3")
    chain = build_audit_chain(settings)
    chain.append(category="api_access", actor="collector", action="read")
    assert build_audit_chain(settings).stats()["records"] == 1
    settings.compliance.audit_backend = "immudb"
    with pytest.raises(ConfigurationError):
        build_audit_chain(settings)


def test_unreadable_payload_is_not_reported_as_healthy(tmp_path):
    path = tmp_path / "audit.sqlite3"
    chain = DatabaseAuditChain(path)
    record = chain.append(category="api_access", actor="collector", action="read")
    with connect(path) as db:
        db.execute("UPDATE audit_records SET payload=?", ("not-json",))
    assert chain.verify_integrity()["consistent"] is False
    with pytest.raises(AuditChainError):
        chain.proof(record.record_id)


def test_production_api_rejects_memory_audit():
    from campus_aegis.api.app import create_app
    from campus_aegis.core.errors import ConfigurationError
    settings = load_settings()
    settings.app.runtime_profile = "production"
    settings.api.auth_mode = "token"
    settings.compliance.audit_backend = "memory"
    with pytest.raises(ConfigurationError, match="persistent audit"):
        create_app(settings=settings)


def test_large_audit_snapshot_verifies_each_anchor_and_batches_replication(tmp_path, monkeypatch):
    from campus_aegis.compliance.audit.clickhouse import ClickHouseAuditReplica

    class Anchor:
        def __init__(self):
            self.digests = {}
            self.checked = []

        def set(self, key, value):
            self.digests[key] = value

        def check(self, key, value):
            self.checked.append(key)
            if self.digests.get(key) != value:
                raise AuditChainError("digest mismatch")

    anchor = Anchor()
    chain = DatabaseAuditChain(tmp_path / "audit.sqlite3", anchor=anchor)
    for index in range(1001):
        chain.append(category="api_access", actor="test", action=f"read-{index}")
    records = chain.verified_replica_snapshot()
    assert len(records) == 1001
    assert anchor.checked == [record.record_id for record in records]
    batch_sizes = []
    replica = ClickHouseAuditReplica("http://unused")

    def capture(sql, *, rows=""):
        assert sql.startswith("INSERT")
        batch_sizes.append(len(rows.splitlines()))

    monkeypatch.setattr(replica, "_query", capture)
    replica.replicate(records)
    assert batch_sizes == [500, 500, 1]

    anchor.digests[records[-1].record_id] = b"wrong"
    with pytest.raises(AuditChainError, match="digest mismatch"):
        chain.verified_replica_snapshot()
