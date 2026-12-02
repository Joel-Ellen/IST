"""持久化审批存储（设计方案 §5.8.3 审批闭环 / §6.5 审批视图）。

审批请求与结论持久化（SQLite，与 jobs/cursors 同库模式），支撑：
- L2 教学核心资产值班确认（30s 超时自动执行并追溯，超时前可人工确认）；
- L3 重大处置双人人工审批（两次人工签名后放行）；
- 审批页面跨重启可见、可追溯（配合审计链 §5.9）。
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import NotFoundError
from campus_aegis.platform.database import connect, migrate
from campus_aegis.zerotrust.approval import ApprovalDecision, ApprovalRequest

MIGRATIONS = [[
    "CREATE TABLE IF NOT EXISTS approval_requests("
    " request_id TEXT PRIMARY KEY, level TEXT NOT NULL, playbook TEXT, asset_ids TEXT NOT NULL,"
    " asset_criticality INTEGER NOT NULL, confidence REAL NOT NULL, tscore REAL, incident_id TEXT,"
    " reason TEXT NOT NULL, impact TEXT NOT NULL, rollback_plan TEXT, requested_by TEXT NOT NULL,"
    " created_at TEXT NOT NULL, guardrail_applied TEXT)",
    "CREATE TABLE IF NOT EXISTS approval_decisions("
    " request_id TEXT PRIMARY KEY, approved INTEGER NOT NULL, auto INTEGER NOT NULL, mode TEXT NOT NULL,"
    " machine_signatures TEXT NOT NULL, human_signatures TEXT NOT NULL, decided_at TEXT NOT NULL,"
    " reason TEXT NOT NULL, timeout_auto_executed INTEGER NOT NULL, obligations TEXT NOT NULL,"
    " decided_by TEXT)",
]]


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _loads(value: str) -> Any:
    return json.loads(value) if value else []


class ApprovalStore:
    """审批请求/结论的持久化读写。"""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        migrate(self.path, "approvals", MIGRATIONS)

    def save_request(self, request: ApprovalRequest) -> None:
        with connect(self.path) as db:
            db.execute(
                "INSERT OR REPLACE INTO approval_requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    request.request_id,
                    request.level.value,
                    request.playbook,
                    _json(request.asset_ids),
                    request.asset_criticality,
                    request.confidence,
                    request.tscore,
                    request.incident_id,
                    request.reason,
                    _json(request.impact),
                    request.rollback_plan,
                    request.requested_by,
                    request.created_at.isoformat(),
                    request.guardrail_applied,
                ),
            )

    def save_decision(self, decision: ApprovalDecision, *, decided_by: str | None = None) -> None:
        with connect(self.path) as db:
            db.execute(
                "INSERT OR REPLACE INTO approval_decisions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    decision.request_id,
                    int(decision.approved),
                    int(decision.auto),
                    decision.mode,
                    _json(decision.machine_signatures),
                    _json(decision.human_signatures),
                    decision.decided_at.isoformat(),
                    decision.reason,
                    int(decision.timeout_auto_executed),
                    _json(decision.obligations),
                    decided_by,
                ),
            )

    def get_request(self, request_id: str) -> ApprovalRequest:
        with connect(self.path) as db:
            row = db.execute("SELECT * FROM approval_requests WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        return ApprovalRequest(
            request_id=row["request_id"],
            level=row["level"],
            playbook=row["playbook"],
            asset_ids=_loads(row["asset_ids"]),
            asset_criticality=row["asset_criticality"],
            confidence=row["confidence"],
            tscore=row["tscore"],
            incident_id=row["incident_id"],
            reason=row["reason"],
            impact=_loads(row["impact"]),
            rollback_plan=row["rollback_plan"],
            requested_by=row["requested_by"],
            created_at=datetime.fromisoformat(row["created_at"]),
            guardrail_applied=row["guardrail_applied"],
        )

    def get_decision(self, request_id: str) -> ApprovalDecision | None:
        with connect(self.path) as db:
            row = db.execute("SELECT * FROM approval_decisions WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            return None
        return ApprovalDecision(
            request_id=row["request_id"],
            approved=bool(row["approved"]),
            auto=bool(row["auto"]),
            mode=row["mode"],
            machine_signatures=_loads(row["machine_signatures"]),
            human_signatures=_loads(row["human_signatures"]),
            decided_at=datetime.fromisoformat(row["decided_at"]),
            reason=row["reason"],
            timeout_auto_executed=bool(row["timeout_auto_executed"]),
            obligations=_loads(row["obligations"]),
        )

    def has_decision(self, request_id: str) -> bool:
        return self.get_decision(request_id) is not None

    def list_pending(self, *, limit: int = 100) -> list[ApprovalRequest]:
        """待批请求：已有结论但未放行且非自动（L2 值班确认 / L3 双人审批待签）。"""

        with connect(self.path) as db:
            rows = db.execute(
                "SELECT r.request_id FROM approval_requests r"
                " JOIN approval_decisions d ON d.request_id = r.request_id"
                " WHERE d.auto = 0 AND d.approved = 0 ORDER BY r.created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self.get_request(row["request_id"]) for row in rows]

    def list(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """请求 + 结论（供审批页面展示与追溯）。"""

        with connect(self.path) as db:
            rows = db.execute(
                "SELECT r.*, d.approved AS d_approved, d.auto AS d_auto, d.mode AS d_mode,"
                " d.human_signatures AS d_human, d.machine_signatures AS d_machine,"
                " d.decided_at AS d_at, d.reason AS d_reason, d.decided_by AS d_by"
                " FROM approval_requests r LEFT JOIN approval_decisions d ON d.request_id = r.request_id"
                " ORDER BY r.created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for row in rows:
            item = {
                "request_id": row["request_id"],
                "level": row["level"],
                "playbook": row["playbook"],
                "asset_ids": _loads(row["asset_ids"]),
                "asset_criticality": row["asset_criticality"],
                "confidence": row["confidence"],
                "tscore": row["tscore"],
                "incident_id": row["incident_id"],
                "reason": row["reason"],
                "impact": _loads(row["impact"]),
                "rollback_plan": row["rollback_plan"],
                "requested_by": row["requested_by"],
                "created_at": row["created_at"],
                "guardrail_applied": row["guardrail_applied"],
                "decision": None,
            }
            if row["d_mode"] is not None:
                item["decision"] = {
                    "approved": bool(row["d_approved"]),
                    "auto": bool(row["d_auto"]),
                    "mode": row["d_mode"],
                    "human_signatures": _loads(row["d_human"]),
                    "machine_signatures": _loads(row["d_machine"]),
                    "decided_at": row["d_at"],
                    "reason": row["d_reason"],
                    "decided_by": row["d_by"],
                }
            out.append(item)
        return out

    def count_pending(self) -> int:
        with connect(self.path) as db:
            return int(db.execute(
                "SELECT COUNT(*) FROM approval_requests r"
                " JOIN approval_decisions d ON d.request_id = r.request_id WHERE d.auto = 0 AND d.approved = 0"
            ).fetchone()[0])

    def latency_report(self, *, limit: int = 10_000) -> dict[str, Any]:
        """人工响应耗时（人工签核/值班确认/超时自动）与自动决策的分组统计。

        ``created_at`` 为审批请求进入队列的时刻，``decided_at`` 为最终裁定时刻；
        未裁定的人工审批不计入延迟样本，单独计入 ``pending``。
        """

        records = self.list(limit=limit)
        groups: dict[str, list[float]] = {"human": [], "auto": [], "timeout_auto": [], "denied": []}
        modes: dict[str, int] = {}
        pending = 0
        for item in records:
            decision = item.get("decision")
            if decision is None:
                pending += 1
                continue
            mode = str(decision.get("mode") or "unknown")
            modes[mode] = modes.get(mode, 0) + 1
            approved = bool(decision.get("approved"))
            auto = bool(decision.get("auto"))
            # 未放行且不是明确驳回：L2 值班确认 / L3 双人审批（含已签 1/2）仍在等待人工
            if not auto and not approved and mode != "denied":
                pending += 1
                continue
            try:
                elapsed = (datetime.fromisoformat(decision["decided_at"])
                           - datetime.fromisoformat(item["created_at"])).total_seconds()
            except (KeyError, TypeError, ValueError):
                continue
            elapsed = max(0.0, elapsed)
            if auto and mode == "duty_confirm_timeout":
                groups["timeout_auto"].append(elapsed)
            elif auto:
                groups["auto"].append(elapsed)
            elif approved:
                groups["human"].append(elapsed)
            else:
                groups["denied"].append(elapsed)  # 人工驳回同样是人工响应
        return {
            "requests": len(records),
            "pending": pending,
            "by_mode": dict(sorted(modes.items())),
            "groups": {name: _latency_summary(samples) for name, samples in groups.items()},
            "note": "本地审批库实测；人工样本需真实值班人员操作，模拟/演练记录不构成 M13 验收",
        }


def _latency_summary(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"count": 0, "p50_s": None, "p95_s": None, "max_s": None, "mean_s": None}
    ordered = sorted(samples)

    def pct(p: float) -> float:
        index = min(len(ordered) - 1, max(0, int(round(p * (len(ordered) - 1)))))
        return round(ordered[index], 3)

    return {
        "count": len(ordered),
        "p50_s": pct(0.5),
        "p95_s": pct(0.95),
        "max_s": round(ordered[-1], 3),
        "mean_s": round(sum(ordered) / len(ordered), 3),
    }
