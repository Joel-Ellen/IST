"""可靠性工程（设计方案 §6.2 / §5.6，M10 ≥98%）。

工具幂等键（task_id+step）、指数退避重试 ≤3、子 Agent 超时 3s 自动切换备用 Worker、
检查点崩溃续跑、降级链（智能体 → 规则引擎 → 人工工单）、critic 复核。
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from campus_aegis.core.errors import CampusAegisError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


class FallbackStage(str, Enum):
    """降级链（§6.2）。"""

    AGENT = "agent"
    RULE_ENGINE = "rule_engine"
    HUMAN_TICKET = "human_ticket"


@dataclass(slots=True)
class RetryOutcome:
    """重试结果记账。"""

    succeeded: bool
    attempts: int
    stage: FallbackStage = FallbackStage.AGENT
    backup_worker_used: bool = False
    last_error: str | None = None
    elapsed_ms: float = 0.0
    result: Any = None
    history: list[str] = field(default_factory=list)


class ReliabilityPolicy:
    """重试 / 超时切换 / 降级链执行器。"""

    def __init__(
        self,
        *,
        max_retry: int = 3,
        backoff_base_s: float = 0.5,
        subagent_timeout_s: float = 3.0,
        backup_worker_switch_s: float = 3.0,
        chain: list[str] | None = None,
    ) -> None:
        self.max_retry = max_retry
        self.backoff_base_s = backoff_base_s
        self.subagent_timeout_s = subagent_timeout_s
        self.backup_worker_switch_s = backup_worker_switch_s
        self.chain = [FallbackStage(s) for s in (chain or ["agent", "rule_engine", "human_ticket"])]
        self._idempotency: dict[str, Any] = {}

    # -- 幂等 -------------------------------------------------------------------------
    def idempotent(self, key: str | None, func: Callable[[], Any]) -> tuple[Any, bool]:
        """按幂等键去重执行；返回 (结果, 是否为缓存命中)。"""

        if key is not None and key in self._idempotency:
            logger.debug("幂等命中: %s", key)
            return self._idempotency[key], True
        result = func()
        if key is not None:
            self._idempotency[key] = result
        return result, False

    def forget(self, key: str) -> None:
        self._idempotency.pop(key, None)

    # -- 重试 -------------------------------------------------------------------------
    def run_with_retry(self, func: Callable[[], Any], *, idempotency_key: str | None = None, label: str = "step") -> RetryOutcome:
        """指数退避重试 ≤max_retry；失败后走降级链。"""

        started = time.perf_counter()
        cached, hit = (None, False)
        if idempotency_key is not None and idempotency_key in self._idempotency:
            cached, hit = self._idempotency[idempotency_key], True
        if hit:
            return RetryOutcome(
                succeeded=True,
                attempts=0,
                result=cached,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
                history=["idempotent_hit"],
            )

        attempts = 0
        last_error: str | None = None
        history: list[str] = []
        for attempt in range(self.max_retry + 1):
            attempts += 1
            try:
                result = func()
                if idempotency_key is not None:
                    self._idempotency[idempotency_key] = result
                return RetryOutcome(
                    succeeded=True,
                    attempts=attempts,
                    result=result,
                    elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
                    history=[*history, f"attempt_{attempt}_ok"],
                )
            except CampusAegisError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                history.append(f"attempt_{attempt}_failed:{exc.code}")
                logger.warning("%s 第 %d 次失败: %s", label, attempts, last_error)
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
                history.append(f"attempt_{attempt}_failed:{type(exc).__name__}")
                logger.warning("%s 第 %d 次异常: %s", label, attempts, last_error)
            if attempt < self.max_retry:
                time.sleep(self.backoff_base_s * (2**attempt))

        return RetryOutcome(
            succeeded=False,
            attempts=attempts,
            stage=self.chain[-1] if self.chain else FallbackStage.HUMAN_TICKET,
            last_error=last_error,
            elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
            history=history,
        )

    # -- 超时与备用 Worker -------------------------------------------------------------
    def should_switch_to_backup(self, elapsed_s: float) -> bool:
        """子 Agent 超时 3s 自动切换备用 Worker（V1.1 新增，§6.2）。"""

        return elapsed_s >= min(self.subagent_timeout_s, self.backup_worker_switch_s)

    def degradation_chain(self) -> list[FallbackStage]:
        return list(self.chain)

    def stats(self) -> dict[str, Any]:
        return {
            "max_retry": self.max_retry,
            "backoff_base_s": self.backoff_base_s,
            "subagent_timeout_s": self.subagent_timeout_s,
            "idempotency_cache_size": len(self._idempotency),
            "chain": [s.value for s in self.chain],
        }