"""Transactional, checksummed schema migrations for SQLite and PostgreSQL."""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from campus_aegis.core.errors import ConfigurationError


def is_postgres(target):
    return isinstance(target, str) and target.startswith(("postgresql://", "postgres://"))


class PostgresConnection:
    """Translate this module's fixed internal qmark SQL contract; never interpolate values."""
    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, parameters=()):
        if statement == "BEGIN IMMEDIATE":
            # Serialize short migration/job state transitions, not handler execution.
            return self.connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("campus_aegis:persistence",))
        if statement.startswith("INSERT OR IGNORE INTO "):
            statement = statement.replace("INSERT OR IGNORE INTO ", "INSERT INTO ", 1) + " ON CONFLICT DO NOTHING"
        if statement.startswith("CREATE TABLE"):
            statement = statement.replace(" REAL", " DOUBLE PRECISION")
        return self.connection.execute(statement.replace("?", "%s"), parameters)


@contextmanager
def connect(path: Path | str):
    if is_postgres(path):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise ConfigurationError("PostgreSQL requires the postgres extra") from exc
        class Row(dict):
            def __getitem__(self, key):
                return list(self.values())[key] if isinstance(key, int) else super().__getitem__(key)
        def row_factory(cursor):
            make = dict_row(cursor)
            return lambda values: Row(make(values))
        try:
            with psycopg.connect(str(path), row_factory=row_factory, connect_timeout=10) as db:
                yield PostgresConnection(db)
        except psycopg.OperationalError as exc:
            # Never echo a credential-bearing connection string or driver exception.
            raise ConfigurationError("PostgreSQL connection unavailable; check configuration and server logs") from exc
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        yield db


def migrate(path: Path | str, namespace: str, versions: list[list[str]]) -> None:
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS schema_migrations(namespace TEXT, version INTEGER, digest TEXT NOT NULL, PRIMARY KEY(namespace,version))")
        installed = {row["version"]: row["digest"] for row in db.execute("SELECT version,digest FROM schema_migrations WHERE namespace=?", (namespace,))}
        if any(version > len(versions) for version in installed):
            raise ConfigurationError(f"Database {namespace} is newer than this application")
        for version, statements in enumerate(versions, 1):
            digest = hashlib.sha256("\n".join(statements).encode()).hexdigest()
            if version in installed:
                if installed[version] != digest:
                    raise ConfigurationError(f"Migration checksum changed: {namespace}/{version}")
                continue
            for statement in statements:
                db.execute(statement)
            db.execute("INSERT INTO schema_migrations VALUES (?,?,?)", (namespace, version, digest))
