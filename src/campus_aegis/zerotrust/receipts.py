"""设备侧处置回执（设计方案 §5.8.2 / M11：下发、验证、回滚回执可查可对账）。

回执记录 PEP/MCP/远端指令通道的**实际执行结果**，不是平台意图：
- ``phase`` 区分 enforce / verify / rollback；
- 每条回执带 ``detail_digest`` 与 ``prev_hash -> chain_hash``，可逐条校验防篡改；
- 同一 ``(record_id, action_id, phase, pep)`` 幂等，重试不会产生重复回执；
- ``stub``/``simulated`` 与真实 ``applied`` 明确区分，绝不把模拟回执计入现场验收。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.platform.database import connect, migrate

logger = get_logger(__name__)

RECEIPT_MIGRATIONS = [[
    "CREATE TABLE pep_receipts (receipt_id TEXT PRIMARY KEY, record_id TEXT, incident_id TEXT,"
    " action_id TEXT NOT NULL, approval_id TEXT, phase TEXT NOT NULL, pep TEXT NOT NULL, layer TEXT,"
    " tool TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, execution_mode TEXT NOT NULL,"
    " latency_ms REAL, detail TEXT NOT NULL, detail_digest TEXT NOT NULL, trace_id TEXT,"
    " simulated INTEGER NOT NULL, attempt INTEGER NOT NULL, created_at TEXT NOT NULL,"
    " prev_hash TEXT NOT NULL, chain_hash TEXT NOT NULL,"
    " UNIQUE(record_id, action_id, phase, pep, attempt))",
    "CREATE INDEX pep_receipts_time ON pep_receipts(created_at, receipt_id)",
    "CREATE INDEX pep_receipts_record ON pep_receipts(record_id)",
]]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


class ReceiptStore:
    """SQLite 回执库（与审批库同构；生产可替换为 PostgreSQL）。"""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self._prepare_legacy_schema()
        migrate(self.path, "pep_receipts", RECEIPT_MIGRATIONS)
        self._restore_legacy_schema()

    # -- 早期本地回执库兼容（schema v1 未含 incident/mode/attempt 字段）----------------
    _LEGACY_TABLE = "pep_receipts_legacy_v1"

    def _prepare_legacy_schema(self) -> None:
        if not self.path.exists():
            return
        with connect(self.path) as db:
            tables = {row["name"] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "pep_receipts" not in tables:
                if self._LEGACY_TABLE in tables:  # 上次升级中断：清理旧索引后继续
                    db.execute("DROP INDEX IF EXISTS pep_receipts_time")
                    db.execute("DROP INDEX IF EXISTS pep_receipts_record")
                return
            columns = {row["name"] for row in db.execute("PRAGMA table_info(pep_receipts)")}
            if "incident_id" in columns and "attempt" in columns:
                return
            db.execute(f"ALTER TABLE pep_receipts RENAME TO {self._LEGACY_TABLE}")
            # SQLite 索引名全局唯一：保留旧索引会阻止新表创建同名索引
            db.execute("DROP INDEX IF EXISTS pep_receipts_time")
            db.execute("DROP INDEX IF EXISTS pep_receipts_record")
            if "schema_migrations" in tables:
                db.execute("DELETE FROM schema_migrations WHERE namespace='pep_receipts'")
            logger.warning("检测到旧版回执库 schema，已备份为 %s 并重建（保留旧回执并重算哈希链）", self._LEGACY_TABLE)

    def _restore_legacy_schema(self) -> None:
        if not self.path.exists():
            return
        with connect(self.path) as db:
            tables = {row["name"] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if self._LEGACY_TABLE not in tables:
                return
            rows = db.execute(f"SELECT * FROM {self._LEGACY_TABLE} ORDER BY rowid").fetchall()
            prev_hash = ""
            inserted = 0
            for raw in rows:
                item = dict(raw)
                detail_text = item.get("detail") or "{}"
                try:
                    detail_digest = hashlib.sha256(detail_text.encode()).hexdigest()
                except Exception:  # noqa: BLE001 - 旧行损坏则跳过，不阻断新库
                    continue
                receipt_id = item["receipt_id"]
                material = {
                    "receipt_id": receipt_id,
                    "record_id": item.get("record_id"),
                    "incident_id": None,
                    "action_id": item["action_id"],
                    "approval_id": item.get("approval_id"),
                    "phase": item["phase"],
                    "pep": item["pep"],
                    "layer": item.get("layer"),
                    "tool": item["tool"],
                    "target": item["target"],
                    "status": item["status"],
                    "execution_mode": "legacy",
                    "latency_ms": item.get("latency_ms"),
                    "detail_digest": detail_digest,
                    "trace_id": item.get("trace_id"),
                    "simulated": bool(item.get("simulated")),
                    "attempt": 1,
                    "created_at": item["created_at"],
                }
                chain_hash = hashlib.sha256((prev_hash + _canonical(material)).encode()).hexdigest()
                cursor = db.execute(
                    "INSERT OR IGNORE INTO pep_receipts (receipt_id,record_id,incident_id,action_id,approval_id,"
                    "phase,pep,layer,tool,target,status,execution_mode,latency_ms,detail,detail_digest,trace_id,"
                    "simulated,attempt,created_at,prev_hash,chain_hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (receipt_id, item.get("record_id"), None, item["action_id"], item.get("approval_id"),
                     item["phase"], item["pep"], item.get("layer"), item["tool"], item["target"], item["status"],
                     "legacy", item.get("latency_ms"), detail_text, detail_digest, item.get("trace_id"),
                     int(bool(item.get("simulated"))), 1, item["created_at"], prev_hash, chain_hash),
                )
                if cursor.rowcount:
                    prev_hash = chain_hash
                    inserted += 1
            db.execute(f"DROP TABLE {self._LEGACY_TABLE}")
            logger.info("旧回执库升级完成：迁移 %d 条并重算哈希链", inserted)

    def record(
        self,
        *,
        action_id: str,
        pep: str,
        tool: str,
        target: str,
        status: str,
        phase: str = "enforce",
        record_id: str | None = None,
        incident_id: str | None = None,
        approval_id: str | None = None,
        layer: str | None = None,
        latency_ms: float | None = None,
        detail: dict[str, Any] | None = None,
        trace_id: str | None = None,
        simulated: bool | None = None,
        execution_mode: str = "unknown",
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """写入回执；同键同内容幂等返回，同键不同内容追加新 attempt（不静默覆盖）。"""

        payload = dict(detail or {})
        detail_text = _canonical(payload)
        detail_digest = hashlib.sha256(detail_text.encode()).hexdigest()
        identity = hashlib.sha256(f"{record_id or 'adhoc'}|{action_id}|{phase}|{pep}".encode()).hexdigest()[:24]
        created = created_at or utcnow().isoformat()
        if simulated is None:
            simulated = status == "simulated"
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM pep_receipts WHERE record_id IS ? AND action_id=? AND phase=? AND pep=?"
                " ORDER BY attempt DESC LIMIT 1",
                (record_id, action_id, phase, pep),
            ).fetchone()
            if existing is not None:
                latest = _row(existing)
                if latest["detail_digest"] == detail_digest and latest["status"] == status:
                    latest["duplicate"] = True
                    return latest
                attempt = int(latest["attempt"]) + 1
            else:
                attempt = 1
            receipt_id = f"rcpt-{identity}" if attempt == 1 else f"rcpt-{identity}-a{attempt}"
            head = db.execute("SELECT chain_hash FROM pep_receipts ORDER BY rowid DESC LIMIT 1").fetchone()
            prev_hash = head["chain_hash"] if head is not None else ""
            material = {
                "receipt_id": receipt_id,
                "record_id": record_id,
                "incident_id": incident_id,
                "action_id": action_id,
                "approval_id": approval_id,
                "phase": phase,
                "pep": pep,
                "layer": layer,
                "tool": tool,
                "target": target,
                "status": status,
                "execution_mode": execution_mode,
                "latency_ms": latency_ms,
                "detail_digest": detail_digest,
                "trace_id": trace_id,
                "simulated": bool(simulated),
                "attempt": attempt,
                "created_at": created,
            }
            chain_hash = hashlib.sha256((prev_hash + _canonical(material)).encode()).hexdigest()
            try:
                db.execute(
                    "INSERT INTO pep_receipts (receipt_id,record_id,incident_id,action_id,approval_id,phase,pep,"
                    "layer,tool,target,status,execution_mode,latency_ms,detail,detail_digest,trace_id,simulated,"
                    "attempt,created_at,prev_hash,chain_hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (receipt_id, record_id, incident_id, action_id, approval_id, phase, pep, layer, tool, target,
                     status, execution_mode, latency_ms, detail_text, detail_digest, trace_id,
                     1 if simulated else 0, attempt, created, prev_hash, chain_hash),
                )
            except Exception as exc:  # noqa: BLE001 - 并发同 attempt 时回读既有回执
                logger.warning("回执并发写入冲突 receipt=%s action=%s err=%s", receipt_id, action_id, exc)
                existing = db.execute("SELECT * FROM pep_receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
                if existing is not None:
                    row = _row(existing)
                    row["duplicate"] = True
                    return row
                raise
        row = self.get(receipt_id)
        assert row is not None
        row["duplicate"] = False
        return row

    def get(self, receipt_id: str) -> dict[str, Any] | None:
        with connect(self.path) as db:
            row = db.execute("SELECT * FROM pep_receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
        return _row(row) if row is not None else None

    def list(self, *, limit: int = 100, record_id: str | None = None, phase: str | None = None) -> list[dict[str, Any]]:
        statement = "SELECT * FROM pep_receipts"
        clauses: list[str] = []
        params: list[Any] = []
        if record_id:
            clauses.append("record_id=?")
            params.append(record_id)
        if phase:
            clauses.append("phase=?")
            params.append(phase)
        if clauses:
            statement += " WHERE " + " AND ".join(clauses)
        statement += " ORDER BY rowid DESC LIMIT ?"
        params.append(limit)
        with connect(self.path) as db:
            rows = db.execute(statement, tuple(params)).fetchall()
        return [_row(row) for row in rows]

    def verify_chain(self) -> dict[str, Any]:
        """逐条重算哈希链；任何 detail/status 篡改都会在对应位置暴露。"""

        with connect(self.path) as db:
            rows = db.execute("SELECT * FROM pep_receipts ORDER BY rowid").fetchall()
        prev_hash = ""
        checked = 0
        for row in rows:
            item = _row(row)
            detail_text = _canonical(item["detail"])
            detail_digest = hashlib.sha256(detail_text.encode()).hexdigest()
            material = {
                "receipt_id": item["receipt_id"],
                "record_id": item["record_id"],
                "incident_id": item["incident_id"],
                "action_id": item["action_id"],
                "approval_id": item["approval_id"],
                "phase": item["phase"],
                "pep": item["pep"],
                "layer": item["layer"],
                "tool": item["tool"],
                "target": item["target"],
                "status": item["status"],
                "execution_mode": item["execution_mode"],
                "latency_ms": item["latency_ms"],
                "detail_digest": detail_digest,
                "trace_id": item["trace_id"],
                "simulated": item["simulated"],
                "attempt": item["attempt"],
                "created_at": item["created_at"],
            }
            expected = hashlib.sha256((prev_hash + _canonical(material)).encode()).hexdigest()
            if detail_digest != item["detail_digest"] or expected != item["chain_hash"] or item["prev_hash"] != prev_hash:
                return {
                    "consistent": False,
                    "checked": checked,
                    "broken_at": item["receipt_id"],
                    "head_hash": prev_hash,
                    "reason": "detail_digest_mismatch" if detail_digest != item["detail_digest"] else "chain_hash_mismatch",
                }
            prev_hash = expected
            checked += 1
        return {"consistent": True, "checked": checked, "broken_at": None, "head_hash": prev_hash, "reason": None}

    def stats(self) -> dict[str, Any]:
        with connect(self.path) as db:
            total = db.execute("SELECT COUNT(*) AS n FROM pep_receipts").fetchone()["n"]
            by_status = {row["status"]: row["n"] for row in db.execute(
                "SELECT status,COUNT(*) AS n FROM pep_receipts GROUP BY status")}
            by_phase = {row["phase"]: row["n"] for row in db.execute(
                "SELECT phase,COUNT(*) AS n FROM pep_receipts GROUP BY phase")}
            simulated = db.execute("SELECT COUNT(*) AS n FROM pep_receipts WHERE simulated=1").fetchone()["n"]
            by_mode = {row["execution_mode"]: row["n"] for row in db.execute(
                "SELECT execution_mode,COUNT(*) AS n FROM pep_receipts GROUP BY execution_mode")}
            retries = db.execute("SELECT COUNT(*) AS n FROM pep_receipts WHERE attempt>1").fetchone()["n"]
        return {
            "total": total, "by_status": by_status, "by_phase": by_phase,
            "by_execution_mode": by_mode, "simulated": simulated, "retries": retries,
            "chain": self.verify_chain(),
        }

    def reconcile(self, *, expected_action_ids: Iterable[str], record_id: str | None = None) -> dict[str, Any]:
        """回执对账：每个预期动作至少一条 enforce 回执，且链完整。"""

        expected = sorted(set(map(str, expected_action_ids)))
        with connect(self.path) as db:
            if record_id:
                rows = db.execute("SELECT action_id FROM pep_receipts WHERE phase='enforce' AND record_id=?",
                                  (record_id,)).fetchall()
            else:
                rows = db.execute("SELECT action_id FROM pep_receipts WHERE phase='enforce'").fetchall()
        seen = {row["action_id"] for row in rows}
        missing = [action for action in expected if action not in seen]
        extra = sorted(seen - set(expected))
        chain = self.verify_chain()
        consistent = not missing and not extra and bool(chain.get("consistent"))
        return {
            "expected": len(expected),
            "observed": len(seen),
            "missing": missing[:50],
            "extra": extra[:50],
            "chain_consistent": bool(chain.get("consistent")),
            "consistent": consistent,
        }

    def export_jsonl(self, path: str | Path, *, limit: int = 100_000) -> Path:
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            for row in reversed(self.list(limit=limit)):
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        return target


def _row(row: Any) -> dict[str, Any]:
    item = dict(row)
    item["detail"] = json.loads(item["detail"]) if item.get("detail") else {}
    item["simulated"] = bool(item.get("simulated"))
    return item
