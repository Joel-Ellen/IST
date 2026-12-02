"""SOAR 引擎：快慢双路径编排（设计方案 §5.8.2 / §6.6 闭环二）。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.constants import ResponsePath
from campus_aegis.core.errors import PlaybookError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.response import Playbook, ResponseRecord
from campus_aegis.zerotrust.soar.fast_path import FastPathExecutor
from campus_aegis.zerotrust.soar.slow_path import SlowPathWorker

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class SoarEngine:
    """快慢双路径 SOAR 入口（生产内核为 Shuffle，见 `shuffle.ShuffleClient`）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.playbooks = container.get("playbook_registry") if container is not None else None
        self.fast = FastPathExecutor(container)
        self.slow = SlowPathWorker(container)
        self.trust = container.get("trust_engine") if container is not None else None
        self._records: list[ResponseRecord] = []

    def respond(
        self,
        *,
        target: str,
        tscore: float | None = None,
        confidence: float = 0.9,
        asset_ids: list[str] | None = None,
        asset_criticality: int = 3,
        incident_id: str | None = None,
        trace_id: str | None = None,
        playbook_name: str | None = None,
        run_slow_path: bool = True,
    ) -> dict[str, Any]:
        """执行响应：选择剧本 → 快路径止血 → 慢路径并行调查。"""

        playbook = self._select(playbook_name, tscore=tscore, confidence=confidence)
        record = self.fast.execute(
            playbook,
            target=target,
            asset_ids=asset_ids,
            tscore=tscore,
            confidence=confidence,
            incident_id=incident_id,
            trace_id=trace_id,
            asset_criticality=asset_criticality,
        )
        record.path = ResponsePath.FAST if playbook.is_fastpath else ResponsePath.SLOW
        self._records.append(record)
        job_id = self.slow.submit(playbook, record, incident_id=incident_id) if run_slow_path and playbook.slowpath_async else None
        return {"record": record.to_json_dict(), "playbook": playbook.name, "slowpath_job": job_id}

    def _select(self, playbook_name: str | None, *, tscore: float | None, confidence: float) -> Playbook:
        if self.playbooks is None:
            raise PlaybookError("剧本注册表不可用")
        if playbook_name:
            return self.playbooks.get(playbook_name)
        playbook = self.playbooks.select(tscore=tscore, confidence=confidence)
        if playbook is None:
            raise PlaybookError("无匹配剧本（trigger 条件未命中）", detail={"tscore": tscore, "confidence": confidence})
        return playbook

    def slow_result(self, job_id: str, *, timeout: float = 10.0) -> dict[str, Any] | None:
        return self.slow.result(job_id, timeout=timeout)

    def records(self) -> list[ResponseRecord]:
        return list(self._records)

    def stats(self) -> dict[str, Any]:
        total = len(self._records) or 1
        latencies = sorted(r.latency_ms() for r in self._records if r.latency_ms() is not None)
        return {
            "records": len(self._records),
            "success_rate": round(sum(1 for r in self._records if r.success) / total, 4),
            "p50_ms": _percentile(latencies, 0.5),
            "p99_ms": _percentile(latencies, 0.99),
            "targets": {"p50_ms": 1850.0, "p99_ms": 3770.0, "design_ref": "§5.8.2"},
            "by_level": {lvl.value: sum(1 for r in self._records if r.level.value == lvl.value) for lvl in {r.level for r in self._records}},
        }


def _percentile(values: list[float | None], pct: float) -> float | None:
    clean = [v for v in values if v is not None]
    if not clean:
        return None
    index = min(len(clean) - 1, max(0, int(round(pct * (len(clean) - 1)))))
    return round(clean[index], 3)