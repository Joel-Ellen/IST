"""处置分级审批与闭环（设计方案 §5.8.3 / §6.4 双签 / §6.5 审批视图）。

| 级别 | 动作示例 | 触发条件 | 审批 |
| L0 观察 | 加密取证、加监控 | 置信度 0.6–0.8 | 自动 |
| L1 限制 | MFA 挑战、限速、会话缩短 | 0.8–0.9 | 自动+事后通报 |
| L2 阻断 | 隔离 VLAN、账号冻结、SDP 拒绝 | ≥0.9 且重要度≤3 | 自动（教学核心资产值班确认，30s 超时自动执行并追溯） |
| L3 重大 | 全校性策略、断网、司法取证 | 战役级 | 安全负责人双人审批 |
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.constants import ActionLevel
from campus_aegis.core.errors import ConflictError, NotFoundError
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel
from campus_aegis.models.response import Playbook

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class ApprovalRequest(AegisModel):
    """审批请求。"""

    request_id: str = Field(default_factory=lambda: new_event_id("apr"))
    level: ActionLevel = ActionLevel.L0_OBSERVE
    playbook: str | None = None
    asset_ids: list[str] = Field(default_factory=list)
    asset_criticality: int = 3
    confidence: float = 0.0
    tscore: float | None = None
    incident_id: str | None = None
    reason: str = ""
    impact: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: str | None = None
    requested_by: str = "responder"
    created_at: datetime = Field(default_factory=utcnow)
    guardrail_applied: str | None = None  # 核心教务/科研护栏（§5.8.2）


class ApprovalDecision(AegisModel):
    """审批结论。"""

    request_id: str
    approved: bool = False
    auto: bool = False
    mode: str = "auto"  # auto / duty_confirm / dual_machine_sign / dual_human_sign / denied
    machine_signatures: list[str] = Field(default_factory=list)
    human_signatures: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=utcnow)
    reason: str = ""
    timeout_auto_executed: bool = False  # L2 值班确认 30s 超时自动执行并追溯
    obligations: dict[str, Any] = Field(default_factory=dict)


class ApprovalMatrix:
    """审批矩阵（含护栏与超时策略）。请求/结论持久化（§5.8.3 可追溯），跨重启可见。"""

    def __init__(self, container: ServiceContainer | None = None, *, store=None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.duty_timeout_s = settings.zerotrust.duty_confirm_timeout_s if settings else 30
        self.guardrail_core_academic = settings.zerotrust.guardrail_core_academic if settings else True
        if store is None and settings is not None:
            from pathlib import Path as _Path

            from campus_aegis.zerotrust.approval_store import ApprovalStore

            path = _Path(settings.zerotrust.approval_database_path)
            if not path.is_absolute():
                path = settings.config_dir.parent / path
            store = ApprovalStore(path)
        self.store = store

    # -- 决策 -------------------------------------------------------------------------
    def evaluate(self, request: ApprovalRequest, playbook: Playbook | None = None) -> ApprovalDecision:
        """按 §5.8.3 表格给出审批结论（框架阶段：自动档可判定，人工档返回待批）。"""

        if self.store is not None:
            self.store.save_request(request)
        guardrail = self._apply_guardrail(request, playbook)
        if guardrail:
            request.guardrail_applied = guardrail

        if request.level == ActionLevel.L0_OBSERVE:
            return self._decide(request, approved=True, auto=True, mode="auto", reason="L0 观察：自动执行")

        if request.level == ActionLevel.L1_RESTRICT:
            return self._decide(
                request,
                approved=True,
                auto=True,
                mode="auto",
                reason="L1 限制：自动执行 + 事后通报",
                obligations={"notify_after": True},
            )

        if request.level == ActionLevel.L2_BLOCK:
            base_obligations: dict[str, Any] = {"guardrail": guardrail} if guardrail else {}
            if request.confidence >= 0.9 and request.asset_criticality <= 3:
                return self._decide(
                    request,
                    approved=True,
                    auto=True,
                    mode="dual_machine_sign",
                    machine_signatures=["orchestrator", "auditor"],
                    reason="L2 阻断：置信度≥0.9 且重要度≤3，机器双签自动执行",
                    obligations=base_obligations,
                )
            return self._decide(
                request,
                approved=False,
                mode="duty_confirm",
                reason=f"教学核心资产需值班确认（{self.duty_timeout_s}s 超时自动执行并追溯）",
                obligations={**base_obligations, "duty_confirm_timeout_s": self.duty_timeout_s, "auto_execute_on_timeout": True},
            )

        return self._decide(
            request,
            approved=False,
            mode="dual_human_sign",
            machine_signatures=["orchestrator", "auditor"],
            reason="L3 重大：需安全负责人双人审批",
            obligations={"human_signers_required": 2, **({"guardrail": guardrail} if guardrail else {})},
        )

    def _apply_guardrail(self, request: ApprovalRequest, playbook: Playbook | None) -> str | None:
        """核心教务/科研白名单护栏：仅阻断攻击源会话而不切断主机网卡（§5.8.2）。"""

        if not self.guardrail_core_academic:
            return None
        if request.asset_criticality >= 4:
            return "block_attack_source_session_only"
        if playbook is not None and playbook.guardrail_whitelist and any(a in playbook.guardrail_whitelist for a in request.asset_ids):
            return "block_attack_source_session_only"
        return None

    def _decide(self, request: ApprovalRequest, **kwargs: Any) -> ApprovalDecision:
        decision = ApprovalDecision(request_id=request.request_id, **kwargs)
        if self.store is not None:
            self.store.save_decision(decision)
        logger.info("审批 %s level=%s mode=%s approved=%s", request.request_id, request.level.value, decision.mode, decision.approved)
        return decision

    # -- 人工审批 ---------------------------------------------------------------------
    def human_sign(self, request_id: str, signer: str, *, approve: bool, comment: str = "") -> ApprovalDecision:
        """人工签核（L3 需两人；工作台审批视图调用，§6.5）。持久化签名进度。"""

        if self.store is None:
            raise NotImplementedError("审批矩阵未配置持久化存储")
        decision = self.store.get_decision(request_id)
        if decision is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        if decision.auto or decision.approved or decision.mode == "denied":
            raise ConflictError(f"审批请求已裁定: {request_id}（mode={decision.mode}）")
        if decision.mode != "dual_human_sign":
            raise ConflictError(f"审批请求不是双人审批模式: {decision.mode}")
        if approve and signer not in decision.human_signatures:
            decision.human_signatures.append(signer)
        required = int(decision.obligations.get("human_signers_required", 2)) if decision.mode == "dual_human_sign" else 1
        if not approve:
            decision.approved = False
            decision.mode = "denied"
            decision.reason = comment or "人工驳回"
        elif len(decision.human_signatures) >= required:
            decision.approved = True
            decision.reason = comment or f"人工双签通过（{', '.join(decision.human_signatures)}）"
        decision.decided_at = utcnow()
        self.store.save_decision(decision, decided_by=signer)
        logger.info("人工签核 %s signer=%s approve=%s approved=%s", request_id, signer, approve, decision.approved)
        return decision

    def duty_confirm(self, request_id: str, signer: str, *, approve: bool, comment: str = "") -> ApprovalDecision:
        """L2 值班确认（教学核心资产，30s 超时前人工确认，§5.8.3）。"""

        if self.store is None:
            raise NotImplementedError("审批矩阵未配置持久化存储")
        decision = self.store.get_decision(request_id)
        if decision is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        if decision.mode != "duty_confirm":
            raise ConflictError(f"审批请求不是值班确认模式: {decision.mode}")
        if approve:
            decision.approved = True
            decision.human_signatures.append(signer)
            decision.reason = comment or f"值班确认放行（{signer}）"
        else:
            decision.approved = False
            decision.mode = "denied"
            decision.reason = comment or f"值班确认驳回（{signer}）"
        decision.decided_at = utcnow()
        self.store.save_decision(decision, decided_by=signer)
        return decision

    def duty_timeout_auto_execute(self, request_id: str) -> ApprovalDecision:
        """L2 值班确认超时自动执行并追溯（§5.8.3）。"""

        decision = self.store.get_decision(request_id) if self.store is not None else None
        if decision is None:
            raise NotFoundError(f"审批请求不存在: {request_id}")
        decision.approved = True
        decision.auto = True
        decision.timeout_auto_executed = True
        decision.mode = "duty_confirm_timeout"
        decision.reason = f"值班确认 {self.duty_timeout_s}s 超时，自动执行并追溯"
        decision.decided_at = utcnow()
        if self.store is not None:
            self.store.save_decision(decision, decided_by="system")
        return decision

    # -- 查询 -------------------------------------------------------------------------
    def pending(self) -> list[ApprovalRequest]:
        return self.store.list_pending() if self.store is not None else []

    def list(self, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.list(limit=limit) if self.store is not None else []

    def decision(self, request_id: str) -> ApprovalDecision | None:
        return self.store.get_decision(request_id) if self.store is not None else None

    def latency_report(self, *, limit: int = 10_000) -> dict[str, Any]:
        """人工/自动审批响应耗时（M12/M13 的本地可核对口径之一）。"""

        if self.store is None:
            return {"persistent": False, "requests": 0, "pending": 0, "groups": {}, "by_mode": {}}
        return {"persistent": True, **self.store.latency_report(limit=limit)}

    def stats(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "guardrail_enabled": self.guardrail_core_academic,
            "duty_timeout_s": self.duty_timeout_s,
        }
        if self.store is None:
            return {**base, "requests": 0, "approved": 0, "pending": 0, "persistent": False}
        records = self.store.list(limit=10_000)
        approved = sum(1 for r in records if r.get("decision", {}).get("approved"))
        return {
            **base,
            "requests": len(records),
            "approved": approved,
            "pending": self.store.count_pending(),
            "persistent": True,
        }