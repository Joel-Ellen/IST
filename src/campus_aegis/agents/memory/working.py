"""工作记忆（任务上下文，设计方案 §6.3）。"""

from __future__ import annotations

import time
from typing import Any

from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


class WorkingMemory:
    """按任务 ID 隔离的短期上下文（含 TTL 与容量上限）。"""

    def __init__(self, *, ttl_s: float = 3600.0, max_items_per_task: int = 500) -> None:
        self.ttl_s = ttl_s
        self.max_items_per_task = max_items_per_task
        self._store: dict[str, dict[str, tuple[float, Any]]] = {}

    def put(self, task_id: str, key: str, value: Any) -> None:
        bucket = self._store.setdefault(task_id, {})
        bucket[key] = (time.monotonic(), value)
        if len(bucket) > self.max_items_per_task:
            oldest = sorted(bucket.items(), key=lambda kv: kv[1][0])[: len(bucket) - self.max_items_per_task]
            for k, _ in oldest:
                bucket.pop(k, None)

    def get(self, task_id: str, key: str, default: Any = None) -> Any:
        item = self._store.get(task_id, {}).get(key)
        if item is None:
            return default
        ts, value = item
        if time.monotonic() - ts > self.ttl_s:
            self._store[task_id].pop(key, None)
            return default
        return value

    def snapshot(self, task_id: str) -> dict[str, Any]:
        return {k: v[1] for k, v in self._store.get(task_id, {}).items()}

    def clear(self, task_id: str | None = None) -> None:
        if task_id is None:
            self._store.clear()
        else:
            self._store.pop(task_id, None)

    def tasks(self) -> list[str]:
        return sorted(self._store)