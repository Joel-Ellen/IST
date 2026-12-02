"""Persistent successful-handler receipts; offsets are acknowledged separately by Kafka."""
import hashlib
import json
import threading
import time
from pathlib import Path
from uuid import uuid4

from campus_aegis.core.errors import ConfigurationError, ConflictError, EventBusError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.platform.database import connect, is_postgres, migrate

MIGRATIONS = [[
    "CREATE TABLE consumer_receipts (group_id TEXT NOT NULL, topic TEXT NOT NULL, event_id TEXT NOT NULL, handler_id TEXT NOT NULL, digest TEXT NOT NULL, processed_at TEXT NOT NULL, PRIMARY KEY(group_id,topic,event_id,handler_id))",
], [
    "CREATE TABLE consumer_inflight (group_id TEXT NOT NULL, topic TEXT NOT NULL, event_id TEXT NOT NULL, handler_id TEXT NOT NULL, digest TEXT NOT NULL, lease_token TEXT, lease_until REAL NOT NULL, PRIMARY KEY(group_id,topic,event_id,handler_id))",
]]


class ConsumerInbox:
    def __init__(self, settings):
        url = settings.storage.business_database_url
        path = Path(settings.bus.consumer_state_path).expanduser()
        self.target = url.get_secret_value() if url else path if path.is_absolute() else settings.config_dir.parent / path
        if url and not is_postgres(self.target):
            raise ConfigurationError("Consumer business storage requires a PostgreSQL URL")
        if not url and settings.graph.backend == "sqlite":
            graph_path = Path(settings.graph.sqlite_path).expanduser()
            graph_path = graph_path if graph_path.is_absolute() else settings.config_dir.parent / graph_path
            if self.target.resolve() == graph_path.resolve():
                raise ConfigurationError("Consumer receipts and graph require separate SQLite files")
        migrate(self.target, "consumer_inbox", MIGRATIONS)
        self.lease_s = settings.bus.kafka_handler_lease_s

    def process(self, group_id, event, handler_id, handler) -> bool:
        digest = hashlib.sha256(json.dumps(event.model_dump(mode="json"), sort_keys=True, ensure_ascii=False,
                                          allow_nan=False, separators=(",", ":")).encode()).hexdigest()
        keys = (group_id, event.topic, event.event_id, handler_id)
        token = str(uuid4())
        where = "group_id=? AND topic=? AND event_id=? AND handler_id=?"
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT digest FROM consumer_receipts WHERE group_id=? AND topic=? AND event_id=? AND handler_id=?", keys).fetchone()
            if row:
                if row[0] != digest:
                    raise ConflictError("Consumed event ID conflicts with its original content")
                return False
            inflight = db.execute("SELECT digest,lease_until FROM consumer_inflight WHERE " + where, keys).fetchone()
            if inflight:
                if inflight[0] != digest:
                    raise ConflictError("In-flight event ID conflicts with its original content")
                if inflight[1] > time.time():
                    raise EventBusError("Consumer handler is already leased")
                db.execute("UPDATE consumer_inflight SET lease_token=?,lease_until=? WHERE " + where,
                           (token, time.time()+self.lease_s, *keys))
            else:
                db.execute("INSERT INTO consumer_inflight VALUES (?,?,?,?,?,?,?)", (*keys, digest, token, time.time()+self.lease_s))
        # Never hold a transaction across user handlers: they may use the same business DB.
        done, lost = threading.Event(), threading.Event()
        def heartbeat():
            while not done.wait(self.lease_s / 3):
                try:
                    with connect(self.target) as db:
                        db.execute("BEGIN IMMEDIATE")
                        row = db.execute("SELECT lease_token FROM consumer_inflight WHERE " + where, keys).fetchone()
                        if not row or row[0] != token:
                            lost.set()
                            return
                        db.execute("UPDATE consumer_inflight SET lease_until=? WHERE " + where + " AND lease_token=?",
                                   (time.time()+self.lease_s, *keys, token))
                except Exception:
                    lost.set()
                    return
        thread = threading.Thread(target=heartbeat, name="aegis-consumer-lease", daemon=True)
        thread.start()
        try:
            handler(event.model_copy(deep=True))
            with connect(self.target) as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT lease_token FROM consumer_inflight WHERE " + where, keys).fetchone()
                if lost.is_set() or not row or row[0] != token:
                    raise EventBusError("Consumer lease lost before receipt commit")
                db.execute("INSERT INTO consumer_receipts VALUES (?,?,?,?,?,?)", (*keys, digest, utcnow().isoformat()))
                db.execute("DELETE FROM consumer_inflight WHERE " + where + " AND lease_token=?", (*keys, token))
        except Exception:
            with connect(self.target) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE consumer_inflight SET lease_until=0,lease_token=NULL WHERE " + where + " AND lease_token=?", (*keys, token))
            raise
        finally:
            done.set()
            thread.join()
        return True
