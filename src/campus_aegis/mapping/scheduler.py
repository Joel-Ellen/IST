"""测绘调度（设计方案 §5.2.1 任务形态 / §7.4 扫描吞吐 12,000 台 ≤24h / M17 覆盖率对账）。

任务形态：全量周巡、增量日巡（DHCP/流量变化触发）、事件触发（影子候选、告警关联 IP）。
分布式 Worker 架构参考 Nemo_Go / ScopeSentry：本框架实现分片规划与档位裁决，执行器为占位。
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.constants import Priority, ScanProfile
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.mapping.engines.base import ProbeStage
from campus_aegis.mapping.engines.catalog import build_engines
from campus_aegis.mapping.profiles import ProfileDecision, ScanProfilePolicy
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class PatrolKind(str, Enum):
    """任务形态（§5.2.1）。"""

    FULL_WEEKLY = "full_weekly"
    INCREMENTAL_DAILY = "incremental_daily"
    EVENT_TRIGGERED = "event_triggered"
    SHADOW_RECHECK = "shadow_recheck"  # 影子候选低扰复核（L1 档 ≤50 pps）


class PatrolPlan(AegisModel):
    """巡检计划（DAG 输入，§5.6 巡检计划生成）。"""

    plan_id: str
    kind: PatrolKind
    profile: ScanProfile
    targets: list[str] = Field(default_factory=list)
    shards: list[list[str]] = Field(default_factory=list)
    concurrency: int = 16
    stages: list[ProbeStage] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    passive_only: bool = False
    created_at: datetime = Field(default_factory=utcnow)
    deadline_s: int = 86400
    task_id: str | None = None

    @property
    def target_count(self) -> int:
        return len(self.targets)


@dataclass(slots=True)
class PatrolRun:
    """一次巡检执行的记账（覆盖率对账 M17）。"""

    plan_id: str
    started_at: datetime = field(default_factory=utcnow)
    finished_at: datetime | None = None
    probed: int = 0
    succeeded: int = 0
    failed: int = 0
    results: list[Any] = field(default_factory=list)
    status: str = "planned"  # planned / running / done / partial / blocked


class MappingScheduler:
    """测绘调度器。"""

    def __init__(self, container: ServiceContainer | None = None, settings: Any | None = None) -> None:
        self.container = container
        self.settings = settings or (container.settings if container else None)
        self.policy = ScanProfilePolicy(self.settings) if self.settings is not None else None
        self.engines = build_engines()
        self._runs: dict[str, PatrolRun] = {}
        self._seq = 0

    # -- 计划 -------------------------------------------------------------------------
    def plan(
        self,
        targets: Iterable[str],
        *,
        kind: PatrolKind = PatrolKind.FULL_WEEKLY,
        profile: ScanProfile | str = ScanProfile.L2_NORMAL,
        concurrency: int | None = None,
        moment: datetime | None = None,
        task_id: str | None = None,
        stages: Sequence[ProbeStage] | None = None,
    ) -> PatrolPlan:
        """生成巡检计划：档位裁决 + 分片 + 阶段编排。"""

        target_list = [str(t) for t in targets]
        decision: ProfileDecision | None = None
        if self.policy is not None:
            decision = self.policy.resolve(profile, target=target_list[0] if target_list else None, moment=moment)
            resolved = decision.profile
            reasons = list(decision.reasons)
            passive_only = decision.passive_only
        else:
            resolved = ScanProfile(profile) if isinstance(profile, str) else profile
            reasons, passive_only = [], resolved == ScanProfile.L0_SILENT

        if kind == PatrolKind.SHADOW_RECHECK and resolved not in {ScanProfile.L0_SILENT, ScanProfile.L1_LOW}:
            resolved = ScanProfile.L1_LOW
            reasons.append("影子复核强制 L1 档（≤50 pps，§5.1.3）")

        stage_list = (
            list(stages)
            if stages
            else ([] if passive_only else [ProbeStage.CENSUS, ProbeStage.PORT_SERVICE, ProbeStage.FINGERPRINT])
        )
        workers = concurrency or (self.settings.scan.worker_concurrency if self.settings else 16)
        self._seq += 1
        plan = PatrolPlan(
            plan_id=f"plan-{utcnow().strftime('%Y%m%d')}-{self._seq:04d}",
            kind=kind,
            profile=resolved,
            targets=target_list,
            shards=self.plan_shards(target_list, workers),
            concurrency=workers,
            stages=stage_list,
            reasons=reasons,
            passive_only=passive_only,
            task_id=task_id,
            deadline_s=86400 if kind == PatrolKind.FULL_WEEKLY else 3600,
        )
        logger.info(
            "巡检计划 %s: kind=%s profile=%s targets=%d shards=%d passive_only=%s",
            plan.plan_id,
            kind.value,
            resolved.value,
            plan.target_count,
            len(plan.shards),
            passive_only,
        )
        return plan

    @staticmethod
    def plan_shards(targets: Sequence[str], concurrency: int) -> list[list[str]]:
        """均分分片（16 并发探针分片，§7.4）。"""

        if concurrency <= 0 or not targets:
            return [list(targets)]
        size = max(1, math.ceil(len(targets) / concurrency))
        return [list(targets[i : i + size]) for i in range(0, len(targets), size)]

    # -- 执行 -------------------------------------------------------------------------
    def run(self, plan: PatrolPlan) -> PatrolRun:
        """执行巡检（框架阶段：登记与档位校验；引擎实调用为占位）。

        TODO(§5.2.1): Worker 池下发 → 引擎 JSON Stream 解析 → 结果经
                      `ingestion.adapters.s11_active_scan_results` 入湖 → 覆盖率对账。
        """

        run = PatrolRun(plan_id=plan.plan_id, status="running")
        self._runs[plan.plan_id] = run
        if plan.passive_only or not plan.stages:
            run.status = "blocked"
            run.finished_at = utcnow()
            logger.info("计划 %s 为纯被动模式，跳过主动探测", plan.plan_id)
            return run
        for engine_name in ("zmap", "naabu", "fingerprintx"):
            engine = self.engines.get(engine_name)
            logger.debug("待执行引擎 %s（命令示例: %s）", engine_name, engine.build_command(plan.targets[:1], plan.profile))
        run.status = "planned"
        run.finished_at = utcnow()
        return run

    def record_run(
        self, plan: PatrolPlan, *, probed: int, succeeded: int, failed: int, status: str = "done",
        results: Sequence[Any] | None = None,
    ) -> PatrolRun:
        """登记一次真实/模拟巡检结果（供执行器回调与覆盖率对账）。

        执行器（Worker 池）只负责产出逐目标结果；本方法保证
        ``probed == succeeded + failed`` 与 ``probed <= plan.target_count``，
        防止覆盖率对账被"计划数"冒充当"实测数"。
        """

        if probed < 0 or succeeded < 0 or failed < 0 or succeeded + failed != probed:
            raise ValueError("巡检计数非法：要求 succeeded + failed == probed 且均非负")
        if probed > plan.target_count:
            raise ValueError("巡检计数非法：probed 超过计划目标数")
        run = PatrolRun(
            plan_id=plan.plan_id,
            probed=probed,
            succeeded=succeeded,
            failed=failed,
            status=status,
            results=list(results or []),
        )
        run.finished_at = utcnow()
        self._runs[plan.plan_id] = run
        return run

    # -- 覆盖率对账（M17）--------------------------------------------------------------
    def coverage(self, *, ledger_total: int | None = None) -> dict[str, Any]:
        """覆盖率对账（目标 12,000 台，§7.1 / M17）。"""

        probed = sum(r.probed for r in self._runs.values())
        target = self.settings.scan.total_coverage_target if self.settings else 12000
        return {
            "runs": len(self._runs),
            "probed": probed,
            "ledger_total": ledger_total,
            "coverage_target": target,
            "coverage_rate": round(probed / target, 4) if target else 0.0,
            "meets_m17": probed >= target,
        }

    def runs(self) -> dict[str, PatrolRun]:
        return dict(self._runs)

    def priority_for(self, kind: PatrolKind) -> Priority:
        return {
            PatrolKind.EVENT_TRIGGERED: Priority.P1,
            PatrolKind.SHADOW_RECHECK: Priority.P1,
            PatrolKind.INCREMENTAL_DAILY: Priority.P2,
            PatrolKind.FULL_WEEKLY: Priority.P3,
        }[kind]