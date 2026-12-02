"""持续信任评分模型（设计方案 §5.8.1）。

Tscore(t) = T_init - g1*I_shadow - g2*R_ctx - g3*S_anomaly(t)
Tscore < 40 触发快路径处置（§5.8.2）。生产由 Flink 流式更新。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import Field

from campus_aegis.core.constants import TSCORE_FASTPATH_THRESHOLD
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel


class TrustSubjectType(str, Enum):
    ASSET = "asset"
    ACCOUNT = "account"
    PERSON = "person"
    SESSION = "session"
    AGENT = "agent"  # 智能体自身信任（§6.4 越权熔断）


class TrustFactors(AegisModel):
    """Tscore 因子。"""

    t_init: float = 100.0
    i_shadow: float = 0.0  # 影子/未纳管因子（0/1 或 0..1）
    r_ctx: float = 0.0  # 上下文风险分（§5.4.3 Rctx）
    s_anomaly: float = 0.0  # 行为异常分（§5.5）
    gamma_shadow: float = 25.0
    gamma_risk: float = 0.35
    gamma_anomaly: float = 30.0


class TrustDecision(str, Enum):
    ALLOW = "allow"
    ALLOW_WITH_MFA = "allow_with_mfa"  # L1 限制
    RESTRICT = "restrict"
    FASTPATH_CONTAIN = "fastpath_contain"  # Tscore < 40
    DENY = "deny"


class TrustScore(AegisModel):
    """信任评分结果（附录 D `/api/v1/trust-score/{subject}`）。"""

    subject: str
    subject_type: TrustSubjectType = TrustSubjectType.ASSET
    factors: TrustFactors = Field(default_factory=TrustFactors)
    tscore: float = 100.0
    decision: TrustDecision = TrustDecision.ALLOW
    computed_at: datetime = Field(default_factory=utcnow)
    threshold_fastpath: float = TSCORE_FASTPATH_THRESHOLD
    evidence_ids: list[str] = Field(default_factory=list)
    ttl_s: int = 300

    @classmethod
    def evaluate(
        cls,
        subject: str,
        *,
        subject_type: TrustSubjectType = TrustSubjectType.ASSET,
        i_shadow: float = 0.0,
        r_ctx: float = 0.0,
        s_anomaly: float = 0.0,
        t_init: float = 100.0,
        gamma_shadow: float = 25.0,
        gamma_risk: float = 0.35,
        gamma_anomaly: float = 30.0,
        threshold_fastpath: float = TSCORE_FASTPATH_THRESHOLD,
    ) -> TrustScore:
        """按 §5.8.1 公式计算评分与处置决策。"""

        factors = TrustFactors(
            t_init=t_init,
            i_shadow=i_shadow,
            r_ctx=r_ctx,
            s_anomaly=s_anomaly,
            gamma_shadow=gamma_shadow,
            gamma_risk=gamma_risk,
            gamma_anomaly=gamma_anomaly,
        )
        score = t_init - gamma_shadow * i_shadow - gamma_risk * r_ctx - gamma_anomaly * s_anomaly
        score = round(max(0.0, min(score, t_init)), 3)
        return cls(
            subject=subject,
            subject_type=subject_type,
            factors=factors,
            tscore=score,
            decision=_decide(score, threshold_fastpath),
            threshold_fastpath=threshold_fastpath,
        )

    def triggers_fastpath(self) -> bool:
        return self.tscore < self.threshold_fastpath


def _decide(score: float, threshold_fastpath: float) -> TrustDecision:
    if score < threshold_fastpath:
        return TrustDecision.FASTPATH_CONTAIN
    if score < 60:
        return TrustDecision.RESTRICT
    if score < 80:
        return TrustDecision.ALLOW_WITH_MFA
    return TrustDecision.ALLOW