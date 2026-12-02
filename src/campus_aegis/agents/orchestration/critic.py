"""critic 复核（设计方案 §6.2 critic 双评 / 附录 B `review`）。

高风险输出由第二角色复评；分歧升级人工（on_disagree: escalate_human）。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.task import ReviewPolicy

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.agents.registry import AgentRegistry

logger = get_logger(__name__)


class CriticVerdict(AegisModel):
    """复核结论。"""

    task_id: str
    critic_role: str | None = None
    agree: bool = True
    reasons: list[str] = Field(default_factory=list)
    escalation: str = "none"  # none / human / prefer_critic
    score: float = 0.0
    checked: list[str] = Field(default_factory=list)


class CriticReview:
    """critic 复核器（规则化复核，LLM 复评见 `llm.gateway`）。"""

    #: 复核检查项（可按角色扩展）
    CHECKS: tuple[str, ...] = (
        "confidence_threshold",  # 置信度是否达标
        "evidence_present",  # 是否附证据链
        "tool_status",  # 工具调用是否有失败/拒绝
        "level_authorization",  # 处置级别是否具备审批
        "citation_verified",  # LLM 输出是否通过引用校验
    )

    def __init__(self, agents: AgentRegistry | None = None, *, min_confidence: float = 0.6) -> None:
        self.agents = agents
        self.min_confidence = min_confidence

    def review(self, task_id: str, result: Any, policy: ReviewPolicy) -> CriticVerdict:
        """对智能体输出做 critic 复核。"""

        verdict = CriticVerdict(task_id=task_id, critic_role=policy.critic)
        if not policy.required or policy.critic is None:
            verdict.reasons.append("critic 未启用")
            return verdict

        confidence = float(getattr(result, "confidence", 0.0) or 0.0)
        verdict.checked.append("confidence_threshold")
        if confidence < self.min_confidence:
            verdict.agree = False
            verdict.reasons.append(f"置信度 {confidence:.2f} 低于阈值 {self.min_confidence:.2f}")

        step_results = list(getattr(result, "step_results", []) or [])
        verdict.checked.append("tool_status")
        denied = [r for r in step_results if r.get("status") == "denied"]
        failed = [r for r in step_results if r.get("status") == "failed"]
        if denied:
            verdict.agree = False
            verdict.reasons.append(f"{len(denied)} 个步骤被护栏拒绝")
        if failed:
            verdict.agree = False
            verdict.reasons.append(f"{len(failed)} 个步骤执行失败")

        evidence = list(getattr(result, "evidence_ids", []) or [])
        verdict.checked.append("evidence_present")
        if not evidence:
            verdict.reasons.append("缺少证据链（不阻断，但需补充）")

        verdict.score = round(max(0.0, 1.0 - 0.25 * len([r for r in verdict.reasons if "低于" in r or "拒绝" in r or "失败" in r])), 3)
        if not verdict.agree:
            verdict.escalation = policy.on_disagree
            logger.info("critic 分歧 task=%s critic=%s → %s", task_id, policy.critic, policy.on_disagree)
        return verdict