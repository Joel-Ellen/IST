"""Immutable masked JSON evidence; SQLite locally or the shared PostgreSQL store."""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from campus_aegis.core.errors import (
    ConfigurationError,
    ConflictError,
    EventBusError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from campus_aegis.core.events import Event
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.platform.database import connect, is_postgres, migrate

logger = get_logger(__name__)

EVIDENCE_MIGRATIONS = [[
    "CREATE TABLE evidence_records (id TEXT PRIMARY KEY, source TEXT NOT NULL, source_key TEXT NOT NULL, classification TEXT NOT NULL, captured_at TEXT NOT NULL, registered_at TEXT NOT NULL, record TEXT NOT NULL, digest TEXT NOT NULL, UNIQUE(source,source_key))",
    "CREATE INDEX evidence_records_time ON evidence_records(registered_at,id)",
    "CREATE INDEX evidence_records_visibility ON evidence_records(classification,registered_at,id)",
], [
    "CREATE TABLE evidence_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL, available_at REAL NOT NULL, lease_until REAL, lease_token TEXT, last_error TEXT, created_at REAL NOT NULL, FOREIGN KEY(id) REFERENCES evidence_records(id))",
    "CREATE INDEX evidence_outbox_ready ON evidence_outbox(state,available_at,lease_until)",
]]
READ_ROLES = {"scout", "assessor", "sentinel", "responder", "orchestrator", "auditor"}
PURPOSES = {"asset_identification", "incident_investigation", "audit"}
RECORD_COLUMNS = "record,digest,id,source,source_key,classification,captured_at,registered_at"


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


class EvidenceStore:
    def __init__(self, container):
        self.container = container
        settings = container.settings
        if settings.storage.business_database_url:
            self.target = settings.storage.business_database_url.get_secret_value()
            if not is_postgres(self.target):
                raise ConfigurationError("Evidence business storage requires a PostgreSQL URL")
        else:
            path = Path(settings.evidence.database_path).expanduser()
            self.target = path if path.is_absolute() else settings.config_dir.parent / path
        self.max_bytes = settings.evidence.max_payload_bytes
        self.masking = container.get("masking_gateway")
        migrate(self.target, "evidence", EVIDENCE_MIGRATIONS)

    def register_many(self, items: list[dict]) -> list[dict]:
        """批量登记证据 + outbox（单事务原子批，§7.4 采集吞吐）。

        每项参数与 :meth:`register` 相同（source/source_record_id/payload/captured_at/actor/
        classification/evidence_id/outbound_event）。整批在一个事务中写入：任一项冲突/非法
        则整批回滚（调用方应回退逐条登记以隔离坏记录）。返回与输入同序的记录列表。
        """

        if not items:
            return []
        prepared = [self._prepare(**item) for item in items]
        return self._persist_many(prepared)

    def register(self, *, source: str, source_record_id: str, payload: dict, captured_at: datetime,
                 actor: str, classification: str = "internal", evidence_id: str | None = None,
                 outbound_event: Event | None = None) -> dict:
        prepared = self._prepare(
            source=source, source_record_id=source_record_id, payload=payload, captured_at=captured_at,
            actor=actor, classification=classification, evidence_id=evidence_id, outbound_event=outbound_event,
        )
        return self._persist_many([prepared])[0]

    def _prepare(self, *, source: str, source_record_id: str, payload: dict, captured_at: datetime,
                 actor: str, classification: str = "internal", evidence_id: str | None = None,
                 outbound_event: Event | None = None) -> dict:
        """校验 + 脱敏 + 计算记录与摘要（不落库；批量路径复用）。"""

        if (not source.strip() or len(source) > 128 or not source_record_id.strip() or len(source_record_id) > 512
                or not actor.strip() or classification not in {"internal", "restricted"}):
            raise ValidationError("Invalid evidence source, actor or classification")
        if captured_at.tzinfo is None or captured_at.utcoffset() is None:
            raise ValidationError("Evidence timestamp must include a timezone")
        if self.masking.backend == "off":
            raise ConfigurationError("Evidence registration requires an enabled masking gateway")
        try:
            if not isinstance(payload, dict) or len(canonical(payload).encode()) > self.max_bytes:
                raise ValidationError("Evidence must be a JSON object within the configured byte limit")
            masked, _ = self.masking.mask_payload(payload)
            # Object keys can contain identifiers too; mask them and reject collisions.
            def mask_keys(value):
                if isinstance(value, dict):
                    result = {}
                    for key, child in value.items():
                        name, _ = self.masking.mask_key(key)
                        if name in result:
                            raise ValidationError("Masking produced ambiguous evidence keys")
                        result[name] = mask_keys(child)
                    return result
                if isinstance(value, list):
                    return [mask_keys(child) for child in value]
                return value
            masked = mask_keys(masked)
            if len(canonical(masked).encode()) > self.max_bytes:
                raise ValidationError("Masked evidence exceeds configured byte limit")
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValidationError("Evidence must contain finite, supported JSON values") from exc
        # Source references may contain account IDs; retain a lookup digest, not the raw value.
        source_key = hashlib.sha256(source_record_id.encode()).hexdigest()
        identity = evidence_id or str(uuid5(NAMESPACE_URL, f"evidence:{source}:{source_key}"))
        if not identity.strip() or len(identity) > 256:
            raise ValidationError("Invalid evidence ID")
        source, _ = self.masking.mask_text(source.strip())
        content = {"id": identity, "source": source, "source_record_digest": source_key,
                   "classification": classification, "captured_at": captured_at.isoformat(),
                   "payload": masked, "masking_backend": self.masking.backend, "taint": "untrusted"}
        request_digest = hashlib.sha256(canonical(content).encode()).hexdigest()
        record = {**content, "registered_by": actor, "registered_at": utcnow().isoformat(), "request_digest": request_digest}
        serialized = canonical(record)
        digest = hashlib.sha256(serialized.encode()).hexdigest()
        prepared_event = None
        if outbound_event:
            if outbound_event.event_id != identity:
                raise ValidationError("Outbox event and evidence IDs must match")
            prepared_event = outbound_event.model_copy(deep=True)
            prepared_event.taint = "untrusted"
            prepared_event.key = self.masking.mask_text(prepared_event.key)[0] if prepared_event.key else None
            prepared_event.trace_id = self.masking.mask_text(prepared_event.trace_id)[0] if prepared_event.trace_id else None
            prepared_event.headers = self.masking.mask_payload(prepared_event.headers)[0]
            prepared_event.source = source
            if prepared_event.__pydantic_extra__:
                prepared_event.__pydantic_extra__ = self.masking.mask_payload(prepared_event.__pydantic_extra__)[0]
        return {
            "identity": identity, "source": source, "source_key": source_key,
            "classification": classification, "record": record, "serialized": serialized,
            "digest": digest, "request_digest": request_digest, "outbound_event": prepared_event,
        }

    def _persist_many(self, prepared_items: list[dict]) -> list[dict]:
        """单事务写入证据记录与 outbox（原子批；任一项冲突整批回滚）。"""

        results: list[dict] = []
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            for item in prepared_items:
                identity = item["identity"]
                rows = db.execute(
                    f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE id=? OR (source=? AND source_key=?)",
                    (identity, item["source"], item["source_key"]),
                ).fetchall()
                if rows:
                    if len(rows) != 1:
                        raise ConflictError("Evidence identity conflicts with an existing source")
                    previous = self._verified(rows[0])
                    if previous["request_digest"] != item["request_digest"]:
                        raise ConflictError("Evidence source or ID already registered with different content")
                    if item["outbound_event"] is not None:
                        self._enqueue(db, item["outbound_event"], previous)
                    results.append(previous)
                    continue
                record, digest = item["record"], item["digest"]
                db.execute("INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?)",
                           (identity, item["source"], item["source_key"], item["classification"],
                            record["captured_at"], record["registered_at"], item["serialized"], digest))
                if item["outbound_event"] is not None:
                    self._enqueue(db, item["outbound_event"], {**record, "sha256": digest})
                results.append({**record, "sha256": digest, "integrity_verified": True})
        return results

    @staticmethod
    def _enqueue(db, event: Event, record: dict):
        event.payload = record["payload"]
        event.headers["evidence_sha256"] = record["sha256"]
        serialized = canonical(event.model_dump(mode="json"))
        digest = hashlib.sha256(serialized.encode()).hexdigest()
        previous = db.execute("SELECT digest FROM evidence_outbox WHERE id=?", (event.event_id,)).fetchone()
        if previous:
            if previous[0] != digest:
                raise ConflictError("Outbox event ID reused with a different envelope")
            return
        now = time.time()
        db.execute("INSERT INTO evidence_outbox(id,event,digest,state,attempts,available_at,created_at) VALUES (?,?,?,'pending',0,?,?)",
                   (event.event_id, serialized, digest, now, now))

    def claim_delivery(self, *, lease_s: float, max_attempts: int, event_id: str | None = None, now: float | None = None):
        now = time.time() if now is None else now
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE evidence_outbox SET state='dead',lease_token=NULL,last_error='attempts_exhausted' WHERE attempts>=? AND (state='pending' OR (state='leased' AND lease_until<=?))", (max_attempts, now))
            extra, args = (" AND id=?", (now, now, max_attempts, event_id)) if event_id else ("", (now, now, max_attempts))
            row = db.execute("SELECT * FROM evidence_outbox WHERE ((state='pending' AND available_at<=?) OR (state='leased' AND lease_until<=?)) AND attempts<?" + extra + " ORDER BY created_at,id LIMIT 1", args).fetchone()
            if not row:
                return None
            token = str(uuid4())
            db.execute("UPDATE evidence_outbox SET state='leased',attempts=attempts+1,lease_until=?,lease_token=? WHERE id=?", (now + lease_s, token, row["id"]))
        return dict(row), token

    def finish_delivery(self, event_id: str, token: str, *, error: str | None = None, retry_delay_s: float = 0) -> bool:
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT attempts FROM evidence_outbox WHERE id=? AND state='leased' AND lease_token=?", (event_id, token)).fetchone()
            if not row:
                return False
            max_attempts = self.container.settings.evidence.delivery_max_attempts
            state = "sent" if error is None else "dead" if row[0] >= max_attempts or error == "integrity_failed" else "pending"
            db.execute("UPDATE evidence_outbox SET state=?,available_at=?,lease_until=NULL,lease_token=NULL,last_error=? WHERE id=? AND lease_token=?",
                       (state, time.time() + retry_delay_s, error, event_id, token))
            return True

    def deliver_many(self, bus, event_ids: list[str], *, raise_on_error: bool = False) -> dict[str, tuple[Event | None, str]]:
        """批量投递 outbox（§7.4）：一次领租 + 一次状态回写，逐条发布到总线。

        语义与 :meth:`deliver_one` 相同：发布失败者保留 pending（指数退避）或按
        ``delivery_max_attempts`` 转 dead；``raise_on_error=True`` 时在状态落盘后整体抛错。
        返回 ``{event_id: (event, state)}``（state 为 sent/pending/dead，或 integrity_failed 情形下
        不包含该 id）。
        """

        if not event_ids:
            return {}
        settings = self.container.settings.evidence
        now = time.time()
        token_by_id: dict[str, str] = {}
        rows_by_id: dict[str, Any] = {}
        evidence_by_id: dict[str, dict] = {}
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE evidence_outbox SET state='dead',lease_token=NULL,last_error='attempts_exhausted'"
                " WHERE attempts>=? AND (state='pending' OR (state='leased' AND lease_until<=?))",
                (settings.delivery_max_attempts, now),
            )
            placeholders = ",".join("?" for _ in event_ids)
            candidates = db.execute(
                f"SELECT * FROM evidence_outbox WHERE id IN ({placeholders})"
                " AND ((state='pending' AND available_at<=?) OR (state='leased' AND lease_until<=?))"
                " AND attempts<?",
                (*event_ids, now, now, settings.delivery_max_attempts),
            ).fetchall()
            for row in candidates:
                token = str(uuid4())
                token_by_id[row["id"]] = token
                rows_by_id[row["id"]] = dict(row)
                db.execute(
                    "UPDATE evidence_outbox SET state='leased',attempts=attempts+1,lease_until=?,lease_token=? WHERE id=?",
                    (now + settings.delivery_lease_s, token, row["id"]),
                )
            if token_by_id:
                evidence_rows = db.execute(
                    f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE id IN ({','.join('?' for _ in token_by_id)})",
                    tuple(token_by_id),
                ).fetchall()
                # dict(row)：RECORD_COLUMNS 首列是 record，索引仍按序号取（_verified 依赖位置）
                evidence_by_id = {r[2]: r for r in evidence_rows}
        results: dict[str, tuple[Event | None, str]] = {}
        errors_by_id: dict[str, str] = {}
        failures: list[str] = []
        for event_id, row in rows_by_id.items():
            error_code: str | None = None
            event: Event | None = None
            try:
                if hashlib.sha256(row["event"].encode()).hexdigest() != row["digest"]:
                    raise ConflictError("Outbox integrity check failed")
                event = Event.model_validate_json(row["event"])
                evidence_row = evidence_by_id.get(event_id)
                if evidence_row is None:
                    raise ConflictError("Outbox evidence is missing")
                record = self._verified(evidence_row)
                if event.event_id != event_id or event.payload != record["payload"] \
                        or event.headers.get("evidence_sha256") != record["sha256"]:
                    raise ConflictError("Outbox event no longer matches saved evidence")
                bus.publish(event)
            except Exception as exc:  # noqa: BLE001 - 与 deliver_one 的分类保持一致
                error_code = "integrity_failed" if isinstance(exc, (ConflictError, ValueError)) else "delivery_failed"
                failures.append(event_id)
                errors_by_id[event_id] = error_code
                logger.warning("批量投递失败 id=%s code=%s err=%s", event_id, error_code, exc)
            if error_code is None:
                results[event_id] = (event, "sent")
            else:
                state = "dead" if error_code == "integrity_failed" or row["attempts"] + 1 >= settings.delivery_max_attempts else "pending"
                results[event_id] = (event, state)  # 失败时 event 可能为 None（不伪造占位事件）
        # 统一回写状态（一次事务）
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            for event_id, (_event, state) in results.items():
                token = token_by_id[event_id]
                if state == "sent":
                    db.execute(
                        "UPDATE evidence_outbox SET state='sent',available_at=?,lease_until=NULL,lease_token=NULL,last_error=NULL WHERE id=? AND lease_token=?",
                        (time.time(), event_id, token),
                    )
                else:
                    attempts = rows_by_id[event_id]["attempts"] + 1
                    delay = min(3600, settings.delivery_retry_delay_s * 2 ** min(attempts, 10))
                    db.execute(
                        "UPDATE evidence_outbox SET state=?,available_at=?,lease_until=NULL,lease_token=NULL,last_error=? WHERE id=? AND lease_token=?",
                        (state, time.time() + delay, errors_by_id.get(event_id, "delivery_failed"), event_id, token),
                    )
        if failures and raise_on_error:
            raise EventBusError("Evidence and events saved; delivery pending or requires intervention")
        return results

    def deliver_one(self, bus, *, event_id: str | None = None, raise_on_error: bool = False) -> bool:
        settings = self.container.settings.evidence
        claimed = self.claim_delivery(lease_s=settings.delivery_lease_s, max_attempts=settings.delivery_max_attempts, event_id=event_id)
        if not claimed:
            return False
        row, token = claimed
        try:
            if hashlib.sha256(row["event"].encode()).hexdigest() != row["digest"]:
                raise ConflictError("Outbox integrity check failed")
            event = Event.model_validate_json(row["event"])
            with connect(self.target) as db:
                evidence_row = db.execute(f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE id=?", (row["id"],)).fetchone()
            if not evidence_row:
                raise ConflictError("Outbox evidence is missing")
            record = self._verified(evidence_row)
            if event.event_id != row["id"] or event.payload != record["payload"] or event.headers.get("evidence_sha256") != record["sha256"]:
                raise ConflictError("Outbox event no longer matches saved evidence")
            bus.publish(event)
        except Exception as exc:
            code = "integrity_failed" if isinstance(exc, (ConflictError, ValueError)) else "delivery_failed"
            delay = min(3600, settings.delivery_retry_delay_s * 2 ** min(row["attempts"], 10))
            self.finish_delivery(row["id"], token, error=code, retry_delay_s=delay)
            if raise_on_error:
                raise EventBusError("Evidence and event saved; delivery pending or requires intervention") from exc
        else:
            self.finish_delivery(row["id"], token)
        return True

    def outbound_event(self, event_id: str) -> tuple[Event, str]:
        """Internal ingestion receipt; return the saved masked envelope, never the input copy."""
        with connect(self.target) as db:
            row = db.execute("SELECT event,digest,state FROM evidence_outbox WHERE id=?", (event_id,)).fetchone()
        if not row or hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
            raise ConflictError("Outbox receipt integrity check failed")
        return Event.model_validate_json(row[0]), row[2]

    def deliveries(self, *, limit: int = 20, offset: int = 0) -> dict:
        if not 1 <= limit <= 100 or offset < 0:
            raise ValidationError("Invalid outbox pagination")
        with connect(self.target) as db:
            count = db.execute("SELECT COUNT(*) FROM evidence_outbox").fetchone()[0]
            rows = db.execute("SELECT id,state,attempts,available_at,lease_until,last_error,created_at FROM evidence_outbox ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            states = {row[0]: row[1] for row in db.execute("SELECT state,COUNT(*) FROM evidence_outbox GROUP BY state").fetchall()}
        return {"count": count, "states": states, "deliveries": [dict(row) for row in rows]}

    def retry_delivery(self, event_id: str):
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM evidence_outbox WHERE id=?", (event_id,)).fetchone()
            if not row:
                raise NotFoundError("Outbox event not found")
            if row[0] != "dead":
                raise ConflictError("Only dead-letter events can be retried manually")
            db.execute("UPDATE evidence_outbox SET state='pending',attempts=0,available_at=?,last_error=NULL WHERE id=?", (time.time(), event_id))

    @staticmethod
    def _verified(row) -> dict:
        if hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
            raise ConflictError("Stored evidence integrity check failed")
        record = json.loads(row[0])
        indexed = tuple(record[key] for key in ("id", "source", "source_record_digest", "classification", "captured_at", "registered_at"))
        if indexed != tuple(row[i] for i in range(2, 8)):
            raise ConflictError("Stored evidence index integrity check failed")
        return {**record, "sha256": row[1], "integrity_verified": True}

    @staticmethod
    def _access(role: str, purpose: str):
        if role not in READ_ROLES or purpose not in PURPOSES:
            raise PermissionDeniedError("Evidence access requires an allowed role and purpose")

    def get(self, evidence_id: str, *, actor: str, role: str, purpose: str) -> dict:
        self._access(role, purpose)
        with connect(self.target) as db:
            row = db.execute(f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE id=?", (evidence_id,)).fetchone()
        if not row:
            raise NotFoundError("Evidence is not registered")
        record = self._verified(row)
        if record["classification"] == "restricted" and (role != "auditor" or purpose != "audit"):
            raise PermissionDeniedError("Restricted evidence requires auditor access for audit")
        self.container.get("audit_chain").append(category="pii_query", actor=actor,
            action="evidence.read", target=evidence_id, params={"purpose": purpose, "sha256": record["sha256"]})
        return record

    def verify_citation(self, evidence_id: str, *, excerpt: str | None, actor: str, role: str,
                        purpose: str) -> dict:
        """引用核验（§5.7.2 Citation Verification）：证据存在、摘要完好、摘录与脱敏内容一致。

        与 `get` 同一访问门控与审计（不返回原文载荷；摘录匹配针对脱敏后内容——即模型实际看到的内容）。
        返回 {"status": "verified"|"missing"|"excerpt_mismatch"|"unauthorized", ...}。
        """

        try:
            self._access(role, purpose)
        except PermissionDeniedError:
            return {"status": "unauthorized"}
        with connect(self.target) as db:
            row = db.execute(f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE id=?", (evidence_id,)).fetchone()
        if not row:
            return {"status": "missing"}
        record = self._verified(row)  # 摘要不一致 → ConflictError（完整性失败不静默）
        if record["classification"] == "restricted" and (role != "auditor" or purpose != "audit"):
            return {"status": "unauthorized"}
        if excerpt:
            text = canonical(record["payload"])
            if excerpt not in text:
                return {"status": "excerpt_mismatch", "sha256": record["sha256"]}
        self.container.get("audit_chain").append(category="pii_query", actor=actor,
            action="evidence.citation_verify", target=evidence_id,
            params={"purpose": purpose, "sha256": record["sha256"], "excerpt_checked": bool(excerpt)})
        return {"status": "verified", "sha256": record["sha256"], "classification": record["classification"]}

    def list(self, *, role: str, purpose: str, limit: int = 20, offset: int = 0) -> dict:
        self._access(role, purpose)
        if not 1 <= limit <= 100 or offset < 0:
            raise ValidationError("Invalid evidence pagination")
        restricted = role == "auditor" and purpose == "audit"
        predicate = "classification IN ('internal','restricted')" if restricted else "classification='internal'"
        with connect(self.target) as db:
            count = db.execute(f"SELECT COUNT(*) FROM evidence_records WHERE {predicate}").fetchone()[0]
            rows = db.execute(f"SELECT {RECORD_COLUMNS} FROM evidence_records WHERE {predicate} ORDER BY registered_at DESC,id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        records = []
        for row in rows:
            record = self._verified(row)
            records.append({key: value for key, value in record.items() if key != "payload"})
        return {"count": count, "limit": limit, "offset": offset, "records": records}
