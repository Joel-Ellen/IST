"""Durable audit chain; integrity evidence, not a substitute for external WORM anchoring."""
from __future__ import annotations

import hashlib
from pathlib import Path

from campus_aegis.compliance.audit.chain import AuditChain, InMemoryHashChain
from campus_aegis.core.errors import AuditChainError, ValidationError
from campus_aegis.core.ids import new_event_id
from campus_aegis.models.audit import AuditRecord
from campus_aegis.platform.database import connect, migrate

MIGRATIONS = [[
    "CREATE TABLE IF NOT EXISTS audit_records(position INTEGER PRIMARY KEY,record_id TEXT UNIQUE NOT NULL,category TEXT NOT NULL,payload TEXT NOT NULL,payload_hash TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS audit_heads(name TEXT PRIMARY KEY,position INTEGER NOT NULL,hash TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS audit_category ON audit_records(category,position)",
]]


class DatabaseAuditChain(AuditChain):
    backend = "database"

    def __init__(self, target: Path | str, *, anchor=None):
        self.target = target
        self.anchor = anchor
        if anchor is not None:
            self.backend = "immudb"
        migrate(target, "audit", MIGRATIONS)

    def append(self, **kwargs):
        params = kwargs.pop("params", None)
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            tail = db.execute("SELECT position,payload,payload_hash FROM audit_records ORDER BY position DESC LIMIT 1").fetchone()
            head = db.execute("SELECT position,hash FROM audit_heads WHERE name='main'").fetchone()
            previous, position = "0" * 64, 0
            if tail:
                last = AuditRecord.model_validate_json(tail[1])
                recomputed = hashlib.sha256(last.canonical_payload().encode()).hexdigest()
                if not head or head[0] != tail[0] or head[1] != last.record_hash or recomputed != last.record_hash or hashlib.sha256(tail[1].encode()).hexdigest() != tail[2]:
                    raise AuditChainError("Audit head mismatch; refusing to extend damaged chain")
                previous, position = last.record_hash, tail[0]+1
            elif head:
                raise AuditChainError("Audit records missing while a head anchor exists")
            record = AuditRecord(record_id=new_event_id("aud"), prev_hash=previous,
                                 immudb_index=position, params_masked=params or {}, **kwargs)
            record.compute_hash()
            if self.anchor is not None:
                self.anchor.set(record.record_id, record.record_hash.encode("ascii"))
            raw = record.model_dump_json()
            db.execute("INSERT INTO audit_records VALUES (?,?,?,?,?)", (position,record.record_id,record.category.value,raw,hashlib.sha256(raw.encode()).hexdigest()))
            db.execute("INSERT OR IGNORE INTO audit_heads VALUES ('main',?,?)", (position,record.record_hash))
            db.execute("UPDATE audit_heads SET position=?,hash=? WHERE name='main'", (position,record.record_hash))
        return record

    def _view(self):
        with connect(self.target) as db:
            # Stable snapshot across records and anchor in both supported databases.
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT position,payload,payload_hash FROM audit_records ORDER BY position").fetchall()
            head = db.execute("SELECT position,hash FROM audit_heads WHERE name='main'").fetchone()
        view = InMemoryHashChain()
        damaged = []
        for index, row in enumerate(rows):
            try:
                record = AuditRecord.model_validate_json(row[1])
            except ValueError as exc:
                raise AuditChainError("Audit payload unreadable") from exc
            if row[0] != index or record.immudb_index != index or hashlib.sha256(row[1].encode()).hexdigest() != row[2]:
                damaged.append(record.record_id)
            view._records.append(record)
            view._index[record.record_id] = index
        if rows:
            view._last_hash = view._records[-1].record_hash
            if not head or head[0] != rows[-1][0] or head[1] != view._last_hash:
                damaged.append("head_anchor")
        elif head:
            damaged.append("head_anchor")
        view.backend = self.backend
        return view, damaged

    def verify_integrity(self):
        try:
            view, damaged = self._view()
        except AuditChainError:
            return {"backend": self.backend, "consistent": False, "tampered": ["unreadable_record"]}
        result = view.verify_integrity()
        result["tampered"] = list(dict.fromkeys(result["tampered"] + damaged))
        if self.anchor is not None and not result["tampered"]:
            try:
                for record in view._records:
                    self.anchor.check(record.record_id, record.record_hash.encode("ascii"))
            except AuditChainError:
                return {**result, "consistent": False, "anchor_verified": False}
            result["anchor_verified"] = True
        result["consistent"] = not result["tampered"]
        return result

    def verified_replica_snapshot(self) -> list[AuditRecord]:
        """Return a single consistent snapshot whose external digests have been verified."""
        view, damaged = self._view()
        if self.anchor is None or damaged or not view.verify_integrity()["consistent"]:
            raise AuditChainError("Source audit integrity or external anchor verification failed")
        for record in view._records:
            self.anchor.check(record.record_id, record.record_hash.encode("ascii"))
        return list(view._records)

    def proof(self, record_id):
        view, damaged = self._view()
        if damaged or not view.verify_integrity()["consistent"]:
            raise AuditChainError("Cannot issue a proof for a damaged audit chain")
        if self.anchor is not None and record_id in view._index:
            record = view._records[view._index[record_id]]
            self.anchor.check(record_id, record.record_hash.encode("ascii"))
        return view.proof(record_id)

    def stats(self):
        view, _ = self._view()
        return view.stats()

    def records(self, *, limit=100, category=None):
        if not 1 <= limit <= 1000:
            raise ValidationError("Audit limit must be between 1 and 1000")
        with connect(self.target) as db:
            rows = db.execute("SELECT payload FROM audit_records WHERE category=? ORDER BY position DESC LIMIT ?", (category,limit)).fetchall() if category else db.execute("SELECT payload FROM audit_records ORDER BY position DESC LIMIT ?", (limit,)).fetchall()
        return [AuditRecord.model_validate_json(row[0]) for row in reversed(rows)]
