"""优先级任务队列（设计方案 §6.2 资源仲裁 / §6.1 调度 ≤200ms）。"""

from __future__ import annotations

import heapq
import itertools
import threading
from typing import Any

from campus_aegis.core.constants import Priority
from campus_aegis.models.task import AgentTaskContract

_PRIORITY_ORDER = {Priority.P0: 0, Priority.P1: 1, Priority.P2: 2, Priority.P3: 3}


class PriorityTaskQueue:
    """按 (优先级, 截止时间, 入队序) 排序的任务队列。"""

    def __init__(self) -> None:
        self._heap: list[tuple[int, float, int, str]] = []
        self._counter = itertools.count()
        self._tasks: dict[str, AgentTaskContract] = {}
        self._lock = threading.RLock()

    def push(self, contract: AgentTaskContract) -> None:
        with self._lock:
            seq = next(self._counter)
            priority = contract.priority if isinstance(contract.priority, Priority) else Priority(contract.priority)
            heapq.heappush(self._heap, (_PRIORITY_ORDER[priority], contract.deadline_at().timestamp(), seq, contract.task_id))
            self._tasks[contract.task_id] = contract

    def pop(self) -> AgentTaskContract | None:
        with self._lock:
            while self._heap:
                _, _, _, task_id = heapq.heappop(self._heap)
                contract = self._tasks.pop(task_id, None)
                if contract is not None:
                    return contract
        return None

    def remove(self, task_id: str) -> AgentTaskContract | None:
        """执行完成后按 ID 出队。堆中的惰性条目由后续 ``pop`` 跳过。"""

        with self._lock:
            return self._tasks.pop(task_id, None)

    def peek(self) -> AgentTaskContract | None:
        with self._lock:
            while self._heap and self._heap[0][3] not in self._tasks:
                heapq.heappop(self._heap)
            item = self._heap[0] if self._heap else None
            return self._tasks.get(item[3]) if item else None

    def __len__(self) -> int:
        with self._lock:
            return len(self._tasks)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"task_id": tid, "priority": c.priority.value, "type": c.type, "assignee": c.assignee}
                for tid, c in sorted(self._tasks.items(), key=lambda kv: kv[1].priority.value)
            ]
