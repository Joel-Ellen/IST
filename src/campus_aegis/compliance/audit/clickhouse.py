"""HTTP client for an audit digest replica in ClickHouse."""
from __future__ import annotations

import json

import httpx

from campus_aegis.core.errors import AuditChainError
from campus_aegis.models.audit import AuditRecord


class ClickHouseAuditReplica:
    INSERT_BATCH_SIZE = 500

    def __init__(self, endpoint: str, *, username: str | None = None, password: str | None = None):
        self.endpoint = endpoint
        self.auth = (username, password or "") if username else None

    def _query(self, sql: str, *, rows: str = "") -> str:
        try:
            response = httpx.post(self.endpoint, params={"query": sql}, content=rows.encode("utf-8"),
                                  auth=self.auth, timeout=20, trust_env=False)
            response.raise_for_status()
            return response.text
        except httpx.HTTPError as exc:
            raise AuditChainError("ClickHouse audit replica request failed") from exc

    def provision(self) -> None:
        self._query("CREATE TABLE IF NOT EXISTS aegis_audit_replica "
                    "(record_id String, digest FixedString(64)) "
                    "ENGINE = ReplacingMergeTree ORDER BY (record_id, digest)")

    def replicate(self, records: list[AuditRecord]) -> None:
        for offset in range(0, len(records), self.INSERT_BATCH_SIZE):
            rows = "".join(json.dumps({"record_id": r.record_id, "digest": r.record_hash}) + "\n"
                           for r in records[offset:offset + self.INSERT_BATCH_SIZE])
            self._query("INSERT INTO aegis_audit_replica FORMAT JSONEachRow", rows=rows)

    def reconcile(self, records: list[AuditRecord]) -> dict:
        expected = {record.record_id: record.record_hash for record in records}
        replica: dict[str, set[str]] = {}
        for line in self._query("SELECT DISTINCT record_id, digest FROM aegis_audit_replica FORMAT JSONEachRow").splitlines():
            row = json.loads(line)
            replica.setdefault(row["record_id"], set()).add(row["digest"])
        missing = sorted(expected.keys() - replica.keys())
        extra = sorted(replica.keys() - expected.keys())
        mismatched = sorted(record_id for record_id in expected.keys() & replica.keys()
                            if replica[record_id] != {expected[record_id]})
        return {"primary_count": len(expected), "replica_count": len(replica),
                "missing": missing, "extra": extra, "mismatched": mismatched,
                "consistent": not (missing or extra or mismatched)}


def reconcile_configured_audit(container, *, sync: bool = False) -> dict:
    config = container.settings.compliance
    if not config.audit_clickhouse_endpoint or config.audit_backend != "immudb":
        raise AuditChainError("Configure the dedicated ClickHouse endpoint and immudb audit backend")
    records = container.get("audit_chain").verified_replica_snapshot()
    replica = ClickHouseAuditReplica(
        config.audit_clickhouse_endpoint, username=config.audit_clickhouse_username,
        password=config.audit_clickhouse_password.get_secret_value() if config.audit_clickhouse_password else None,
    )
    if sync:
        replica.provision()
        replica.replicate(records)
    return replica.reconcile(records)
