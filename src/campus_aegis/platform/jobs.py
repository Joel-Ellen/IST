"""Durable leased jobs. Handlers must be idempotent; delivery is at least once."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from uuid import uuid4

from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.platform.database import connect, migrate

MIGRATIONS = [[
    "CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL, request_key TEXT UNIQUE, actor TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL, available_at REAL NOT NULL, lease_until REAL, lease_token TEXT, result TEXT, error TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)",
    "CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(state, available_at, lease_until)",
]]


class JobStore:
    def __init__(self, path: Path | str):
        self.path = path
        migrate(path, "jobs", MIGRATIONS)

    @classmethod
    def from_settings(cls, settings):
        configured_url = settings.jobs.database_url or settings.storage.business_database_url
        if configured_url is not None:
            from campus_aegis.platform.database import is_postgres
            url = configured_url.get_secret_value()
            if not is_postgres(url):
                raise ValidationError("jobs.database_url must be a PostgreSQL URL")
            return cls(url)
        path = Path(settings.jobs.database_path).expanduser()
        return cls(path if path.is_absolute() else settings.config_dir.parent / path)

    @staticmethod
    def _decode(row):
        value = dict(row)
        for field in ("payload", "result"):
            value[field] = json.loads(value[field]) if value[field] else None
        value.pop("lease_token", None)
        value.pop("request_key", None)
        return value

    def submit(self, kind, payload, *, actor, request_key=None, max_attempts=3):
        raw = json.dumps(payload, sort_keys=True, allow_nan=False)
        digest = hashlib.sha256((kind + raw).encode()).hexdigest()
        if request_key is not None and (not request_key.strip() or len(request_key) > 256):
            raise ValidationError("Invalid idempotency key")
        # Scope idempotency to authenticated actor.
        key = json.dumps([actor, request_key]) if request_key is not None else None
        now, job_id = time.time(), str(uuid4())
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            if key:
                row = db.execute("SELECT * FROM jobs WHERE request_key=?", (key,)).fetchone()
                if row:
                    if row["digest"] != digest:
                        raise ValidationError("Idempotency key reused with different job input")
                    return self._decode(row)
            db.execute("INSERT INTO jobs(id,kind,payload,digest,request_key,actor,state,max_attempts,available_at,created_at,updated_at) VALUES (?,?,?,?,?,?, 'queued',?,?,?,?)",
                       (job_id, kind, raw, digest, key, actor, max_attempts, now, now, now))
        return self.get(job_id)

    def get(self, job_id):
        with connect(self.path) as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"Job not found: {job_id}")
        return self._decode(row)

    def list(self, *, limit=100, offset=0):
        with connect(self.path) as db:
            count = db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            rows = db.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return {"count": count, "jobs": [self._decode(row) for row in rows]}

    def claim(self, *, lease_s, now=None):
        now = time.time() if now is None else now
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE jobs SET state='failed',error='Worker lease expired; attempts exhausted',updated_at=? WHERE state='running' AND lease_until<=? AND attempts>=max_attempts", (now, now))
            row = db.execute("SELECT * FROM jobs WHERE (state='queued' AND available_at<=?) OR (state='running' AND lease_until<=? AND attempts<max_attempts) ORDER BY created_at LIMIT 1", (now, now)).fetchone()
            if row is None:
                return None
            token = str(uuid4())
            db.execute("UPDATE jobs SET state='running',attempts=attempts+1,lease_until=?,lease_token=?,updated_at=? WHERE id=?", (now + lease_s, token, now, row["id"]))
        return self.get(row["id"]), token

    def heartbeat(self, job_id, token, lease_s):
        now = time.time()
        with connect(self.path) as db:
            return db.execute("UPDATE jobs SET lease_until=? WHERE id=? AND lease_token=? AND state='running' AND lease_until>?", (now + lease_s, job_id, token, now)).rowcount == 1

    def finish(self, job_id, token, *, result=None, error=None, retry_delay_s=0, retryable=True):
        now = time.time()
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM jobs WHERE id=? AND lease_token=? AND state='running' AND lease_until>?", (job_id, token, now)).fetchone()
            if row is None:
                return False  # A stale worker cannot overwrite a newer attempt.
            state = 'succeeded' if error is None else ('queued' if retryable and row['attempts'] < row['max_attempts'] else 'failed')
            db.execute("UPDATE jobs SET state=?,result=?,error=?,available_at=?,lease_until=NULL,lease_token=NULL,updated_at=? WHERE id=?", (state, json.dumps(result, allow_nan=False), error, now + retry_delay_s, now, job_id))
        return True

    def cancel(self, job_id):
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM jobs WHERE id=?", (job_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"Job not found: {job_id}")
            if row[0] != "queued":
                raise ValidationError("Only queued jobs can be cancelled; running side effects cannot be rolled back")
            db.execute("UPDATE jobs SET state='cancelled',updated_at=? WHERE id=?", (time.time(), job_id))
        return self.get(job_id)
