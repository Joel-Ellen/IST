"""处置剧本与处置记录（设计方案 §5.8.2 快慢双路径 / §5.8.3 分级审批 / 附录 C）。"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, model_validator

from campus_aegis.core.constants import RESPONSE_TIMING_MARKS, ActionLevel, Priority, ResponsePath
from campus_aegis.core.errors import PlaybookError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import Json
from campus_aegis.models.base import AegisModel


class TriggerSpec(AegisModel):
    """剧本触发条件（附录 C `trigger`）。"""

    tscore_below: float | None = None
    confidence: str | None = None  # 表达式字符串，如 ">=0.9"
    alert_layers: list[str] = Field(default_factory=list)
    incident_severity: list[str] = Field(default_factory=list)
    extra: Json = Field(default_factory=dict)

    def matches(self, *, tscore: float | None = None, confidence: float | None = None) -> bool:
        if self.tscore_below is not None and tscore is not None and tscore >= self.tscore_below:
            return False
        if self.confidence and confidence is not None:
            return _eval_threshold(self.confidence, confidence)
        return True


def _eval_threshold(expr: str, value: float) -> bool:
    """解析 `>=0.9` / `<40` / `==1` 形式的阈值表达式。"""

    expr = expr.strip()
    for op in (">=", "<=", "==", ">", "<"):
        if expr.startswith(op):
            try:
                bound = float(expr[len(op) :].strip())
            except ValueError as exc:
                raise PlaybookError(f"非法阈值表达式: {expr}") from exc
            return {
                ">=": value >= bound,
                "<=": value <= bound,
                "==": value == bound,
                ">": value > bound,
                "<": value < bound,
            }[op]
    raise PlaybookError(f"阈值表达式缺少比较符: {expr}")


class ApprovalSpec(AegisModel):
    """审批与护栏（附录 C `approval`；§5.8.3 分级）。"""

    level: ActionLevel = ActionLevel.L2_BLOCK
    auto_if: Json = Field(default_factory=dict)
    guardrail: Json = Field(default_factory=dict)
    else_approver: str | None = Field(default=None, alias="else")
    dual_machine_sign: bool = True  # Orchestrator + Auditor 机器双签（§6.4）
    dual_human_sign: bool = False  # L3 追加人工双签
    duty_confirm_timeout_s: int = 30

    model_config = AegisModel.model_config


class VerifySpec(AegisModel):
    """处置验证（附录 C `verify`；§5.8.3 反向探测确认生效）。"""

    tool: str
    expect: str = "denied"
    timeout_s: float = 5.0
    args: Json = Field(default_factory=dict)


class RollbackSpec(AegisModel):
    """回滚动作（附录 C `rollback`）。"""

    tool: str
    args: Json = Field(default_factory=dict)
    requires_approval: bool = False


class PlaybookAction(AegisModel):
    """并行原子动作（附录 C `parallel_actions[]`）。"""

    id: str
    tool: str
    params: Json = Field(default_factory=dict)
    budget_ms: int | None = None
    pep: str | None = None  # packetfence / cilium / openziti
    verify: VerifySpec | None = None
    rollback: RollbackSpec | None = None
    critical: bool = True  # 失败是否触发 on_failure

    @model_validator(mode="before")
    @classmethod
    def _lift_budget(cls, data: Any) -> Any:
        """把 params.budget_ms 提升到动作级（附录 C 写法）。"""

        if isinstance(data, dict):
            params = data.get("params")
            if isinstance(params, dict) and "budget_ms" in params and data.get("budget_ms") is None:
                data = dict(data)
                data["budget_ms"] = params["budget_ms"]
        return data


class SlowPathStep(AegisModel):
    """慢路径异步步骤（附录 C `slowpath_async[]`，3–8s）。"""

    tool: str
    args: Json = Field(default_factory=dict)
    deadline_s: float = 8.0
    push: str | list[str] | None = None  # soc_dashboard / workbench / itsm（附录 C 允许列表）


class OnFailureSpec(AegisModel):
    """失败处理（附录 C `on_failure`：重试后转人工升级）。"""

    retry: int = 2
    then: Literal["escalate_human", "abort", "open_ticket"] = "escalate_human"
    auto_rollback: bool = True


class Playbook(AegisModel):
    """处置剧本（附录 C）。"""

    name: str = Field(alias="playbook")
    version: int = 4
    mode: Literal["fastpath_precompiled", "standard", "manual"] = "fastpath_precompiled"
    description: str | None = None
    trigger: TriggerSpec = Field(default_factory=TriggerSpec)
    approval: ApprovalSpec = Field(default_factory=ApprovalSpec)
    parallel_actions: list[PlaybookAction] = Field(default_factory=list)
    slowpath_async: list[SlowPathStep] = Field(default_factory=list)
    on_failure: OnFailureSpec = Field(default_factory=OnFailureSpec)
    audit: Literal["always", "on_failure", "never"] = "always"
    metrics_hook: list[str] = Field(default_factory=lambda: list(RESPONSE_TIMING_MARKS))
    guardrail_whitelist: list[str] = Field(default_factory=list)  # 核心教务/科研资产

    model_config = AegisModel.model_config

    @classmethod
    def from_yaml(cls, source: str | Path) -> Playbook:
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8") if path.exists() else str(source)
        except OSError as exc:
            raise PlaybookError(f"无法读取剧本: {source} ({exc})") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PlaybookError(f"剧本 YAML 解析失败: {exc}") from exc
        if not isinstance(data, dict):
            raise PlaybookError("剧本根节点必须是映射")
        try:
            return cls.model_validate(data)
        except Exception as exc:  # pydantic.ValidationError
            raise PlaybookError(f"剧本校验失败: {exc}") from exc

    @property
    def is_fastpath(self) -> bool:
        return self.mode == "fastpath_precompiled"

    def action(self, action_id: str) -> PlaybookAction | None:
        return next((a for a in self.parallel_actions if a.id == action_id), None)


class ActionResult(AegisModel):
    action_id: str
    tool: str
    status: Literal["succeeded", "failed", "skipped", "rolled_back"] = "succeeded"
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: float | None = None
    verify_status: Literal["passed", "failed", "skipped"] = "skipped"
    rollback_status: Literal["not_needed", "succeeded", "failed"] = "not_needed"
    detail: Json = Field(default_factory=dict)


class ResponseRecord(AegisModel):
    """处置记录（§5.8.3 闭环 + §7.3 t0–t4 打点）。"""

    record_id: str
    incident_id: str | None = None
    alert_ids: list[str] = Field(default_factory=list)
    playbook: str
    playbook_version: int = 1
    path: ResponsePath = ResponsePath.FAST
    level: ActionLevel = ActionLevel.L2_BLOCK
    priority: Priority = Priority.P1
    asset_ids: list[str] = Field(default_factory=list)
    action_results: list[ActionResult] = Field(default_factory=list)
    timings_ms: dict[str, float] = Field(default_factory=dict)  # t_detect/t_decide/t_dispatch/t_effect/t_verify
    approval_ids: list[str] = Field(default_factory=list)
    success: bool = False
    escalated_to_human: bool = False
    audit_record_ids: list[str] = Field(default_factory=list)
    trace_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)

    def latency_ms(self) -> float | None:
        """端到端响应时延（M12：t_detect → t_verify）。"""

        if "t_detect" in self.timings_ms and "t_verify" in self.timings_ms:
            return round(self.timings_ms["t_verify"] - self.timings_ms["t_detect"], 3)
        return None