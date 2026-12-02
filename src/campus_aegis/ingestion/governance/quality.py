"""数据质量稽核（设计方案 §4.2 L2：质量稽核 / §7.3 打点）。"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.events import Event, EventType

#: 各事件类型的必备字段（缺失即降分；关键事件缺失即拒绝）
REQUIRED_FIELDS: dict[EventType, list[str]] = {
    EventType.PASSIVE_FLOW: ["src_ip", "dst_ip", "protocol"],
    EventType.ALERT: ["rule_id", "title"],
    EventType.ACTIVE_SCAN_RESULT: ["target_ip"],
    EventType.TOPOLOGY_CHANGE: ["switch_id", "port"],
    EventType.IDENTITY_BINDING: ["account"],
    EventType.PHYSICAL_EVENT: ["room_id"],
    EventType.ICS_EVENT: ["function_code"],
    EventType.SHADOW_CANDIDATE: ["reason"],
}
CRITICAL_TYPES: frozenset[EventType] = frozenset({EventType.ALERT, EventType.INCIDENT})


@dataclass(slots=True)
class QualityVerdict:
    """稽核结论。"""

    accepted: bool = True
    score: float = 1.0
    reasons: list[str] = field(default_factory=list)
    dedup_key: str | None = None
    duplicate: bool = False


class QualityAuditor:
    """事件质量稽核器：完整性、时效性、去重。"""

    def __init__(self, settings: Settings | None = None, *, dedup_window_s: float = 300.0, max_staleness_s: float = 3600.0) -> None:
        self.settings = settings
        self.dedup_window_s = dedup_window_s
        self.max_staleness_s = max_staleness_s
        self._seen: dict[str, float] = {}
        self.stats: dict[str, int] = {"accepted": 0, "rejected": 0, "duplicates": 0, "stale": 0}

    def audit(self, event: Event) -> QualityVerdict:
        verdict = QualityVerdict()
        payload = _flatten(event.payload)

        required = REQUIRED_FIELDS.get(event.event_type, [])
        missing = [f for f in required if not payload.get(f) and not payload.get(f.replace("_", "."))]
        if missing:
            verdict.score -= 0.3 * len(missing)
            verdict.reasons.append(f"missing_fields={missing}")
            if event.event_type in CRITICAL_TYPES:
                verdict.accepted = False

        age = time.time() - event.occurred_at.timestamp()
        if age > self.max_staleness_s:
            verdict.score -= 0.2
            verdict.reasons.append(f"stale_event age_s={int(age)}")
            self.stats["stale"] += 1

        dedup_key = self.dedup_key(event)
        verdict.dedup_key = dedup_key
        now = time.monotonic()
        self._prune(now)
        if dedup_key in self._seen and now - self._seen[dedup_key] <= self.dedup_window_s:
            verdict.duplicate = True
            verdict.score -= 0.4
            verdict.reasons.append("duplicate_within_window")
            self.stats["duplicates"] += 1
            if event.event_type not in CRITICAL_TYPES:
                verdict.accepted = False
        else:
            self._seen[dedup_key] = now

        verdict.score = round(max(0.0, min(1.0, verdict.score)), 3)
        self.stats["accepted" if verdict.accepted else "rejected"] += 1
        return verdict

    def forget(self, verdict: QualityVerdict) -> None:
        """Release a newly observed key when downstream persistence/publication fails."""
        if verdict.dedup_key and not verdict.duplicate:
            self._seen.pop(verdict.dedup_key, None)

    def dedup_key(self, event: Event) -> str:
        """去重键：基于原始载荷（ECS 标准化会注入时间戳，不能作为去重依据）。"""

        payload = event.payload
        raw = payload.get("raw", payload) if isinstance(payload, dict) else payload
        material = f"{event.topic}|{event.event_type.value}|{event.key}|{_stable(raw)}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]

    def _prune(self, now: float) -> None:
        if len(self._seen) < 10000:
            return
        expired = [k for k, ts in self._seen.items() if now - ts > self.dedup_window_s]
        for key in expired:
            self._seen.pop(key, None)


def _flatten(payload: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in payload.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, f"{path}."))
        else:
            out[path] = value
            out[key] = value
    return out


def _stable(payload: Any) -> str:
    import json

    try:
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    except TypeError:  # pragma: no cover
        return str(payload)
