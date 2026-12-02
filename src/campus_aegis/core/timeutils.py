"""时间工具：统一 UTC ISO-8601 与单调时钟打点（§7.3）。"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    """当前 UTC 时间（带时区）。"""

    return datetime.now(timezone.utc)


def to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def epoch_ms(dt: datetime | None = None) -> int:
    return int((dt or utcnow()).timestamp() * 1000)


class Stopwatch:
    """单调时钟计时器，用于 t0–t4 处置时延打点与 SLA 判定。"""

    __slots__ = ("_start", "marks")

    def __init__(self) -> None:
        self._start = time.perf_counter()
        self.marks: dict[str, float] = {}

    def mark(self, name: str) -> float:
        """记录一个打点，返回自开始以来的毫秒数。"""

        elapsed_ms = self.elapsed_ms()
        self.marks[name] = elapsed_ms
        return elapsed_ms

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self._start) * 1000.0

    def as_dict(self) -> dict[str, Any]:
        return {"elapsed_ms": round(self.elapsed_ms(), 3), "marks": dict(self.marks)}