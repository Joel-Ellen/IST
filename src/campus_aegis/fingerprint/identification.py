"""Identify submitted observations and retain durable, source-linked decisions."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid4, uuid5

from campus_aegis.core.errors import ConflictError, GraphStoreError, NotFoundError, ValidationError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import AssetType
from campus_aegis.models.graph import NodeLabel
from campus_aegis.platform.database import connect, is_postgres, migrate

IDENTIFICATION_MIGRATIONS = [[
    "CREATE TABLE IF NOT EXISTS decisions (id TEXT PRIMARY KEY, device TEXT NOT NULL, observed_at TEXT NOT NULL, payload TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS decisions_device ON decisions(device, observed_at)",
    "CREATE TABLE IF NOT EXISTS projections (id TEXT PRIMARY KEY, applied INTEGER NOT NULL DEFAULT 0)",
], ["INSERT OR IGNORE INTO projections(id,applied) SELECT id,0 FROM decisions"], [
    "CREATE TABLE identification_reviews (id TEXT PRIMARY KEY, decision_id TEXT NOT NULL UNIQUE, device TEXT NOT NULL, payload TEXT NOT NULL)",
    "CREATE INDEX identification_reviews_device ON identification_reviews(device)",
], [
    "CREATE TABLE identification_review_events (id TEXT PRIMARY KEY, decision_id TEXT NOT NULL, device TEXT NOT NULL, revision INTEGER NOT NULL, previous_id TEXT NOT NULL UNIQUE, payload TEXT NOT NULL, UNIQUE(decision_id,revision))",
    "CREATE INDEX identification_review_events_device ON identification_review_events(device)",
]]


class IdentificationService:
    def __init__(self, container):
        self.container = container
        settings = container.settings
        database_url = settings.storage.business_database_url
        if database_url is not None:
            self.path = database_url.get_secret_value()
            if not is_postgres(self.path):
                raise ValidationError("storage.business_database_url must be a PostgreSQL URL")
        else:
            configured = settings.fingerprint.identification_store_path
            self.path = Path(configured) if configured else Path(settings.app.data_dir) / "identification" / "history.sqlite3"
            if not self.path.is_absolute():
                self.path = settings.config_dir.parent / self.path
            if settings.graph.backend == "sqlite":
                graph_path = Path(settings.graph.sqlite_path).expanduser()
                if not graph_path.is_absolute():
                    graph_path = settings.config_dir.parent / graph_path
                if graph_path.resolve() == self.path.resolve():
                    raise ValidationError("Graph and identification history require separate SQLite files")
        migrate(self.path, "identification", IDENTIFICATION_MIGRATIONS)

    def _connect(self):
        return connect(self.path)

    def identify(self, device: str, observation: Observation, evidence_ids: list[str], *, idempotency_key: str | None = None) -> dict:
        if idempotency_key is not None and (not idempotency_key.strip() or len(idempotency_key) > 256):
            raise ValidationError("Invalid idempotency key")
        store = self.container.get("graph_store")
        node = store.get_node(NodeLabel.ASSET, device)
        if node is None:
            raise NotFoundError(f"Asset not found: {device}")
        if observation.device_uuid not in (None, device):
            raise ValidationError("Observation device_uuid differs from target asset")
        if not (any(record for group in (observation.sessions, observation.packets, observation.probe_results, observation.peer_stats) for record in group)
                or any(domain.strip() for domain in observation.dns_queries)):
            raise ValidationError("At least one observation modality is required")
        if not evidence_ids or any(not item.strip() for item in evidence_ids):
            raise ValidationError("Nonempty source evidence IDs are required")
        try:
            json.dumps(observation.model_dump(mode="json"), allow_nan=False)
        except ValueError as exc:
            raise ValidationError("Observation contains nonfinite numeric values") from exc
        observation = observation.model_copy(deep=True, update={"device_uuid": device})
        request_digest = hashlib.sha256(json.dumps({"observation": observation.model_dump(mode="json"), "evidence_ids": evidence_ids}, sort_keys=True, allow_nan=False).encode()).hexdigest()
        decision_id = str(uuid5(NAMESPACE_URL, f"{device}:{idempotency_key}")) if idempotency_key else str(uuid4())
        with self._connect() as db:
            existing = db.execute("SELECT payload FROM decisions WHERE id=?", (decision_id,)).fetchone()
        if existing:
            payload = json.loads(existing[0])
            if payload.get("request_digest") != request_digest:
                raise ValidationError("Idempotency key reused with different input")
            self._apply(payload)
            return payload
        engine = self.container.get("fusion_engine")
        result = engine.identify(observation)
        model = engine.trained.artifact_metadata if engine.trained else None
        payload = {"id": decision_id, "device_uuid": device, "observed_at": utcnow().isoformat(),
                   "request_digest": request_digest, "rules_version": engine.library.version, "input_evidence_ids": evidence_ids, "observation": observation.model_dump(mode="json"),
                   "result": result.model_dump(mode="json"),
                   "model": {k: model[k] for k in ("model_version", "model_sha256")} if model else None}
        # Commit evidence before updating the graph; graph failures never erase the decision record.
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO decisions VALUES (?, ?, ?, ?)",
                       (decision_id, device, payload["observed_at"], json.dumps(payload, ensure_ascii=False, allow_nan=False)))
            db.execute("INSERT OR IGNORE INTO projections(id) VALUES (?)", (decision_id,))
            payload = json.loads(db.execute("SELECT payload FROM decisions WHERE id=?", (decision_id,)).fetchone()[0])
        if payload.get("request_digest") != request_digest:
            raise ValidationError("Idempotency key reused with different input")
        self._apply(payload)
        return payload

    def _apply(self, payload: dict) -> None:
        device = payload["device_uuid"]
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            latest = db.execute("SELECT id FROM decisions WHERE device=? ORDER BY observed_at DESC,id DESC LIMIT 1", (device,)).fetchone()
            if latest[0] != payload["id"]:
                db.execute("UPDATE projections SET applied=1 WHERE id=?", (payload["id"],))
                return  # Replaying an older request must not roll back newer classifications.
            try:
                store = self.container.get("graph_store")
                node = store.get_node(NodeLabel.ASSET, device)
                if node is None:
                    raise NotFoundError(f"Asset missing during projection: {device}")
                result = payload["result"]
                node = node.model_copy(deep=True)
                node.props.update({"asset_type": result["asset_type"],
                                   "identification_confidence": result["confidence"], "identification_layer": result["layer"],
                                   "needs_human_review": result["needs_human_review"], "identification_id": payload["id"],
                                   "identification_evidence": list(dict.fromkeys(payload["input_evidence_ids"] + result["evidence_ids"]))})
                review, head, _ = self._review_state(db, payload["id"])
                node.props.update({"human_confirmation": review,
                                   "human_review_head": head,
                                   "confirmed_asset_type": review["asset_type"] if review else None})
                if review:
                    node.props["needs_human_review"] = False
                elif head:
                    node.props["needs_human_review"] = True
                store.upsert_node(node)
            except Exception as exc:
                raise GraphStoreError("Decision saved; asset update pending. Retry the same idempotency key or reconcile.") from exc
            db.execute("UPDATE projections SET applied=1 WHERE id=?", (payload["id"],))

    def confirm(self, device: str, decision_id: str, asset_type: AssetType, reason: str,
                evidence_ids: list[str], *, actor: str, idempotency_key: str) -> dict:
        """Finalize one human annotation per decision without altering model output."""
        if not actor.strip() or not reason.strip() or not evidence_ids or any(not item.strip() for item in evidence_ids):
            raise ValidationError("Actor, reason and nonempty evidence IDs are required")
        if not idempotency_key.strip() or len(idempotency_key) > 256:
            raise ValidationError("Invalid idempotency key")
        content = {"device_uuid": device, "decision_id": decision_id, "asset_type": asset_type.value,
                   "reason": reason.strip(), "evidence_ids": evidence_ids, "actor": actor}
        digest = hashlib.sha256(json.dumps(content, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        review_id = str(uuid5(NAMESPACE_URL, f"human-confirmation:{device}:{actor}:{idempotency_key}"))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            decision = db.execute("SELECT payload FROM decisions WHERE id=? AND device=?", (decision_id, device)).fetchone()
            if not decision:
                raise NotFoundError("Identification not found for this asset")
            existing = db.execute("SELECT payload FROM identification_reviews WHERE id=? OR decision_id=?", (review_id, decision_id)).fetchall()
            if existing:
                if len(existing) != 1:
                    raise ConflictError("Confirmation key conflicts with an existing annotation")
                review = json.loads(existing[0][0])
                if review["id"] != review_id or review["request_digest"] != digest:
                    raise ConflictError("Identification already confirmed or idempotency key reused")
            else:
                latest = db.execute("SELECT id FROM decisions WHERE device=? ORDER BY observed_at DESC,id DESC LIMIT 1", (device,)).fetchone()
                if latest[0] != decision_id:
                    raise ConflictError("A newer identification exists; refresh before confirming")
                review = {**content, "id": review_id, "request_digest": digest, "confirmed_at": utcnow().isoformat(), "source": "human"}
                db.execute("INSERT INTO identification_reviews VALUES (?,?,?,?)", (review_id, decision_id, device, json.dumps(review, ensure_ascii=False)))
                db.execute("UPDATE projections SET applied=0 WHERE id=?", (decision_id,))
        self._apply(json.loads(decision[0]))
        return review

    @staticmethod
    def _review_state(db, decision_id: str) -> tuple[dict | None, dict | None, list[dict]]:
        row = db.execute("SELECT payload FROM identification_reviews WHERE decision_id=?", (decision_id,)).fetchone()
        initial = json.loads(row[0]) if row else None
        events = [json.loads(row[0]) for row in db.execute(
            "SELECT payload FROM identification_review_events WHERE decision_id=? ORDER BY revision", (decision_id,)).fetchall()]
        head = events[-1] if events else initial
        return (None if head and head.get("operation") == "revoke" else head), head, events

    def revise_confirmation(self, device: str, decision_id: str, *, expected_review_id: str,
                            operation: str, asset_type: AssetType | None, reason: str,
                            evidence_ids: list[str], actor: str, idempotency_key: str) -> dict:
        """Append a correction/revocation using an optimistic head precondition."""
        if operation not in {"correct", "revoke"} or (operation == "correct") != (asset_type is not None):
            raise ValidationError("Correction requires a category; revocation must not include one")
        if not actor.strip() or not reason.strip() or not evidence_ids or any(not item.strip() for item in evidence_ids):
            raise ValidationError("Actor, reason and nonempty evidence IDs are required")
        if not expected_review_id.strip() or not idempotency_key.strip() or len(idempotency_key) > 256:
            raise ValidationError("Expected review and valid idempotency key are required")
        content = {"device_uuid": device, "decision_id": decision_id, "previous_id": expected_review_id,
                   "operation": operation, "asset_type": asset_type.value if asset_type else None,
                   "reason": reason.strip(), "evidence_ids": evidence_ids, "actor": actor}
        digest = hashlib.sha256(json.dumps(content, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        event_id = str(uuid5(NAMESPACE_URL, f"human-review-event:{device}:{actor}:{idempotency_key}"))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            decision = db.execute("SELECT payload FROM decisions WHERE id=? AND device=?", (decision_id, device)).fetchone()
            if not decision:
                raise NotFoundError("Identification not found for this asset")
            existing = db.execute("SELECT payload FROM identification_review_events WHERE id=?", (event_id,)).fetchone()
            if existing:
                event = json.loads(existing[0])
                if event["request_digest"] != digest:
                    raise ConflictError("Idempotency key reused with different annotation")
            else:
                latest = db.execute("SELECT id FROM decisions WHERE device=? ORDER BY observed_at DESC,id DESC LIMIT 1", (device,)).fetchone()
                if latest[0] != decision_id:
                    raise ConflictError("A newer identification exists; refresh before editing")
                active, head, events = self._review_state(db, decision_id)
                if not head:
                    raise ConflictError("Identification has no confirmation to revise")
                if head["id"] != expected_review_id:
                    raise ConflictError("Confirmation changed; refresh before editing")
                if operation == "revoke" and not active:
                    raise ConflictError("Confirmation is already revoked")
                event = {**content, "id": event_id, "revision": len(events) + 1,
                         "request_digest": digest, "confirmed_at": utcnow().isoformat(), "source": "human"}
                db.execute("INSERT INTO identification_review_events VALUES (?,?,?,?,?,?)",
                           (event_id, decision_id, device, event["revision"], expected_review_id, json.dumps(event, ensure_ascii=False)))
                db.execute("UPDATE projections SET applied=0 WHERE id=?", (decision_id,))
        self._apply(json.loads(decision[0]))
        return event

    def export_confirmations(self) -> list[dict]:
        """导出全部人工标注审核记录（跨设备，供复核与 M1/M2 持续达标审计）。

        每条记录包含：设备、决策、模型预测 vs 人工确认类型、复核人、理由、证据、
        观测/确认时间与操作类型（confirm/correct/revoke）。撤销的确认 confirmed_asset_type 为 null。
        """

        with self._connect() as db:
            review_rows = db.execute("SELECT device, decision_id, payload FROM identification_reviews").fetchall()
            event_rows = db.execute(
                "SELECT device, decision_id, payload FROM identification_review_events ORDER BY decision_id, revision"
            ).fetchall()
            decision_rows = {row[0]: json.loads(row[1]) for row in db.execute("SELECT id, payload FROM decisions").fetchall()}

        events_by_decision: dict[str, list[dict]] = {}
        for _device, decision_id, payload in event_rows:
            events_by_decision.setdefault(decision_id, []).append(json.loads(payload))

        out: list[dict] = []
        for device, decision_id, payload in review_rows:
            review = json.loads(payload)
            events = events_by_decision.get(decision_id, [])
            head = events[-1] if events else review
            decision = decision_rows.get(decision_id, {})
            result = decision.get("result", {}) if isinstance(decision, dict) else {}
            out.append({
                "device_uuid": device,
                "decision_id": decision_id,
                "confirmed_asset_type": head.get("asset_type") if head.get("operation") != "revoke" else None,
                "operation": head.get("operation", "confirm"),
                "actor": head.get("actor"),
                "reason": head.get("reason"),
                "evidence_ids": head.get("evidence_ids", []),
                "confirmed_at": head.get("confirmed_at"),
                "model_asset_type": result.get("asset_type"),
                "model_confidence": result.get("confidence"),
                "model_layer": result.get("layer"),
                "observed_at": decision.get("observed_at"),
                "revision_count": len(events),
            })
        out.sort(key=lambda r: (r["confirmed_at"] or "", r["device_uuid"]))
        return out

    def reconcile(self, *, limit: int = 100) -> dict:
        with self._connect() as db:
            rows = db.execute("SELECT d.payload FROM decisions d JOIN projections p ON d.id=p.id WHERE p.applied=0 ORDER BY d.observed_at LIMIT ?", (limit,)).fetchall()
        applied, failures = 0, []
        for row in rows:
            payload = json.loads(row[0])
            try:
                self._apply(payload)
                applied += 1
            except GraphStoreError:
                failures.append(payload["id"])
        return {"processed": applied, "pending_ids": failures}

    def history(self, device: str, *, limit: int = 100, offset: int = 0) -> dict:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValidationError("Invalid history pagination")
        with self._connect() as db:
            count = db.execute("SELECT COUNT(*) FROM decisions WHERE device=?", (device,)).fetchone()[0]
            rows = db.execute("SELECT payload FROM decisions WHERE device=? ORDER BY observed_at DESC, id DESC LIMIT ? OFFSET ?",
                              (device, limit, offset)).fetchall()
            decisions = [json.loads(row[0]) for row in rows]
            for decision in decisions:
                active, head, events = self._review_state(db, decision["id"])
                if head:
                    decision["human_confirmation"] = active
                if events:
                    initial = db.execute("SELECT payload FROM identification_reviews WHERE decision_id=?", (decision["id"],)).fetchone()
                    decision["human_review_head"] = head
                    decision["confirmation_history"] = [json.loads(initial[0]), *events]
        return {"count": count, "limit": limit, "offset": offset, "decisions": decisions}
