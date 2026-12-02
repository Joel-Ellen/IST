"""Explicit, transactionally verified SQLite identification history import."""
from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, ValidationError
from campus_aegis.fingerprint.identification import IDENTIFICATION_MIGRATIONS
from campus_aegis.platform.database import connect, is_postgres, migrate


def import_history(source: Path, target: str) -> dict:
    if not is_postgres(target):
        raise ConfigurationError("History import requires a PostgreSQL target")
    # Stream a consistent read-only source snapshot; never mutate/create the source.
    inserted = 0
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as src:
        src.execute("BEGIN")
        total = src.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        migrate(target, "identification", IDENTIFICATION_MIGRATIONS)
        with connect(target) as db:
            db.execute("BEGIN IMMEDIATE")
            for row in src.execute("SELECT id,device,observed_at,payload FROM decisions ORDER BY observed_at,id"):
                parsed = json.loads(row[3])
                if parsed.get("id") != row[0] or parsed.get("device_uuid") != row[1]:
                    raise ValidationError("Source history contains inconsistent IDs")
                existing = db.execute("SELECT device,observed_at,payload FROM decisions WHERE id=?", (row[0],)).fetchone()
                if existing:
                    if existing[0] != row[1] or existing[1] != row[2] or json.loads(existing[2]) != parsed:
                        raise ValidationError("Target decision ID conflicts with source; import rolled back")
                else:
                    db.execute("INSERT INTO decisions VALUES (?,?,?,?)", row)
                    inserted += 1
                # Destination projection must be verified, not copied blindly.
                db.execute("INSERT OR IGNORE INTO projections(id,applied) VALUES (?,0)", (row[0],))
            has_reviews = src.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identification_reviews'").fetchone()
            if has_reviews:
                for row in src.execute("SELECT id,decision_id,device,payload FROM identification_reviews"):
                    parsed = json.loads(row[3])
                    if (parsed.get("id"), parsed.get("decision_id"), parsed.get("device_uuid")) != row[:3]:
                        raise ValidationError("Source confirmation contains inconsistent IDs")
                    decision = db.execute("SELECT device FROM decisions WHERE id=?", (row[1],)).fetchone()
                    if not decision or decision[0] != row[2]:
                        raise ValidationError("Source confirmation has no matching decision")
                    existing = db.execute("SELECT id,decision_id,device,payload FROM identification_reviews WHERE id=? OR decision_id=?", (row[0], row[1])).fetchall()
                    if existing:
                        if len(existing) != 1 or tuple(existing[0][i] for i in range(3)) != row[:3] or json.loads(existing[0][3]) != parsed:
                            raise ValidationError("Target confirmation conflicts with source; import rolled back")
                    else:
                        db.execute("INSERT INTO identification_reviews VALUES (?,?,?,?)", row)
                        db.execute("UPDATE projections SET applied=0 WHERE id=?", (row[1],))
            has_events = src.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identification_review_events'").fetchone()
            if has_events:
                for row in src.execute("SELECT id,decision_id,device,revision,previous_id,payload FROM identification_review_events ORDER BY decision_id,revision"):
                    parsed = json.loads(row[5])
                    if (parsed.get("id"), parsed.get("decision_id"), parsed.get("device_uuid"), parsed.get("revision"), parsed.get("previous_id")) != row[:5]:
                        raise ValidationError("Source confirmation event contains inconsistent IDs")
                    if row[3] == 1:
                        previous = db.execute("SELECT id,device FROM identification_reviews WHERE decision_id=?", (row[1],)).fetchone()
                    else:
                        previous = db.execute("SELECT id,device FROM identification_review_events WHERE decision_id=? AND revision=?", (row[1], row[3]-1)).fetchone()
                    if not previous or previous[0] != row[4] or previous[1] != row[2]:
                        raise ValidationError("Source confirmation event has a broken revision chain")
                    existing = db.execute("SELECT id,decision_id,device,revision,previous_id,payload FROM identification_review_events WHERE id=? OR (decision_id=? AND revision=?) OR previous_id=?",
                                          (row[0], row[1], row[3], row[4])).fetchall()
                    if existing:
                        if len(existing) != 1 or tuple(existing[0][i] for i in range(5)) != row[:5] or json.loads(existing[0][5]) != parsed:
                            raise ValidationError("Target confirmation revision conflicts with source; import rolled back")
                    else:
                        db.execute("INSERT INTO identification_review_events VALUES (?,?,?,?,?,?)", row)
                        db.execute("UPDATE projections SET applied=0 WHERE id=?", (row[1],))
    return {"source_records": total, "inserted": inserted, "already_present": total-inserted}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identification-sqlite", type=Path, required=True)
    args = parser.parse_args()
    settings = load_settings()
    if settings.storage.business_database_url is None:
        raise ConfigurationError("Configure storage.business_database_url before importing")
    print(json.dumps(import_history(args.identification_sqlite, settings.storage.business_database_url.get_secret_value())))


if __name__ == "__main__":
    main()
