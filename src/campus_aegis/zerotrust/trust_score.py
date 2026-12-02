"""持续信任评分引擎（设计方案 §5.8.1）。

Tscore(t) = T_init − γ1·I_shadow − γ2·R_ctx − γ3·S_anomaly(t)
Tscore < 40 触发快路径处置（§5.8.2）。生产由 Flink 流式更新。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.constants import TSCORE_FASTPATH_THRESHOLD
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.core.logging import get_logger
from campus_aegis.models.trust import TrustDecision, TrustScore, TrustSubjectType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class TrustScoreEngine:
    """信任评分引擎（含流式订阅与缓存）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.t_init = settings.zerotrust.tscore_init if settings else 100.0
        self.gamma_shadow = settings.zerotrust.gamma_shadow if settings else 25.0
        self.gamma_risk = settings.zerotrust.gamma_risk if settings else 0.35
        self.gamma_anomaly = settings.zerotrust.gamma_anomaly if settings else 30.0
        self.threshold = settings.zerotrust.fastpath_threshold if settings else TSCORE_FASTPATH_THRESHOLD
        self._cache: dict[str, TrustScore] = {}

    def evaluate(
        self,
        subject: str,
        *,
        subject_type: TrustSubjectType | str = TrustSubjectType.ASSET,
        i_shadow: float = 0.0,
        r_ctx: float = 0.0,
        s_anomaly: float = 0.0,
    ) -> TrustScore:
        """按公式计算并缓存评分；低于阈值时发布事件触发快路径。"""

        score = TrustScore.evaluate(
            subject,
            subject_type=TrustSubjectType(subject_type) if isinstance(subject_type, str) else subject_type,
            i_shadow=i_shadow,
            r_ctx=r_ctx,
            s_anomaly=s_anomaly,
            t_init=self.t_init,
            gamma_shadow=self.gamma_shadow,
            gamma_risk=self.gamma_risk,
            gamma_anomaly=self.gamma_anomaly,
            threshold_fastpath=self.threshold,
        )
        self._cache[subject] = score
        if score.triggers_fastpath() and self.container is not None:
            self._publish(score)
        return score

    def get(self, subject: str) -> TrustScore | None:
        return self._cache.get(subject)

    def factors_from_platform(self, subject: str) -> dict[str, float]:
        """从平台状态汇总因子（影子标记 / Rctx / 行为异常分）。

        TODO(§5.8.1): Flink 流式聚合（图谱影子状态 + §5.4.3 Rctx + §5.5 异常分）。
        """

        return {"i_shadow": 0.0, "r_ctx": 0.0, "s_anomaly": 0.0, "status": "placeholder"}

    def _publish(self, score: TrustScore) -> None:
        bus = self.container.get("event_bus") if self.container else None
        if bus is None:
            return
        bus.publish(
            Event(
                topic=EventBusTopic.TRUST_SCORE_UPDATED.value,
                event_type=EventType.RESPONSE_ACTION,
                key=score.subject,
                payload={
                    "subject": score.subject,
                    "tscore": score.tscore,
                    "decision": score.decision.value,
                    "triggers_fastpath": score.triggers_fastpath(),
                    "factors": score.factors.to_json_dict(),
                },
                source="trust_score",
            )
        )
        logger.info("Tscore 触发快路径: subject=%s score=%.1f (<%.1f)", score.subject, score.tscore, self.threshold)

    def snapshot(self) -> dict[str, Any]:
        decisions: dict[str, int] = {}
        for score in self._cache.values():
            decisions[score.decision.value] = decisions.get(score.decision.value, 0) + 1
        return {
            "subjects": len(self._cache),
            "by_decision": decisions,
            "fastpath_count": sum(1 for s in self._cache.values() if s.decision == TrustDecision.FASTPATH_CONTAIN),
            "threshold": self.threshold,
            "gammas": {"shadow": self.gamma_shadow, "risk": self.gamma_risk, "anomaly": self.gamma_anomaly},
        }