"""智能体任务契约（设计方案 §6.2 / 附录 B）。

契约字段：task_id、type、priority、inputs(evidence)、constraints(scan_profile/deadline/pii_mask/business_window)、
steps(tool+args)、review(critic/on_disagree)、outputs(schema/include)、sla、checkpoint。
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from campus_aegis.core.constants import Priority, ScanProfile
from campus_aegis.core.errors import ValidationError
from campus_aegis.core.ids import idempotency_key
from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import Json
from campus_aegis.models.base import AegisModel

_SCAN_PROFILE_ALIASES: dict[str, ScanProfile] = {
    "campus_safe_l0": ScanProfile.L0_SILENT,
    "campus_safe_l1": ScanProfile.L1_LOW,
    "campus_safe_l2": ScanProfile.L2_NORMAL,
    "campus_safe_l3": ScanProfile.L3_FULL,
    "l0": ScanProfile.L0_SILENT,
    "l1": ScanProfile.L1_LOW,
    "l2": ScanProfile.L2_NORMAL,
    "l3": ScanProfile.L3_FULL,
}


class TaskState(str, Enum):
    """任务生命周期状态（编排状态机节点，§6.2）。"""

    PENDING = "pending"
    SCHEDULED = "scheduled"
    RUNNING = "running"
    WAITING_CRITIC = "waiting_critic"
    WAITING_HUMAN = "waiting_human"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMEOUT = "timeout"
    DEGRADED = "degraded"  # 降级链：智能体 -> 规则引擎 -> 人工工单
    CANCELLED = "cancelled"


TERMINAL_STATES: frozenset[TaskState] = frozenset(
    {TaskState.SUCCEEDED, TaskState.FAILED, TaskState.TIMEOUT, TaskState.CANCELLED}
)


class TaskStep(AegisModel):
    """任务步骤（工具调用）。幂等键 = task_id + step_index。"""

    tool: str
    args: Json = Field(default_factory=dict)
    index: int | None = None
    timeout_s: float | None = None
    on_error: Literal["retry", "skip", "abort", "degrade"] = "retry"
    max_retry: int | None = None
    risk_level: Literal["read", "write", "high_risk"] = "read"

    def with_index(self, index: int) -> TaskStep:
        self.index = index
        return self

    def compute_idempotency_key(self, task_id: str) -> str:
        idx = self.index if self.index is not None else 0
        return idempotency_key(task_id, idx, self.tool)


class TaskInputs(AegisModel):
    """任务输入证据（附录 B `inputs`）。"""

    evidence_ids: list[str] = Field(default_factory=list)
    asset_hint: Json = Field(default_factory=dict)
    alert_ids: list[str] = Field(default_factory=list)
    incident_id: str | None = None
    scope: Json = Field(default_factory=dict)
    extra: Json = Field(default_factory=dict)


class TaskConstraints(AegisModel):
    """任务约束（附录 B `constraints`）。"""

    scan_profile: str = "campus_safe_L1"
    deadline_s: int = 300
    pii_mask: bool = True
    business_window: str = "exclude_class_hours"
    sensitive_segment_passive_only: bool = True
    max_targets: int | None = None
    allowed_tools: list[str] | None = None
    forbidden_tools: list[str] = Field(default_factory=list)

    @property
    def resolved_scan_profile(self) -> ScanProfile:
        key = self.scan_profile.strip().lower()
        if key not in _SCAN_PROFILE_ALIASES:
            raise ValidationError(
                f"未知扫描策略档: {self.scan_profile}",
                detail={"allowed": sorted(_SCAN_PROFILE_ALIASES)},
            )
        return _SCAN_PROFILE_ALIASES[key]


class ReviewPolicy(AegisModel):
    """critic 复核策略（§6.2 critic 双评 / 附录 B `review`）。"""

    critic: str | None = None  # 复评角色（如 assessor）
    on_disagree: Literal["escalate_human", "prefer_critic", "prefer_assignee", "vote"] = "escalate_human"
    dual_sign_min_level: str = "L2"
    required: bool = True


class TaskOutputSpec(AegisModel):
    """输出契约（附录 B `outputs`）。"""

    schema_: str = Field(default="generic_v1", alias="schema")
    include: list[str] = Field(default_factory=list)
    destination: str | None = None  # graph / itsm / dashboard

    model_config = AegisModel.model_config


class SlaSpec(AegisModel):
    """SLA 与可靠性参数（§6.2 / 附录 B `sla`）。"""

    success_rate: float = 0.98
    timeout_s: int = 300
    retry: int = 3
    backup_worker_switch_s: float = 3.0
    scheduling_budget_ms: int = 200


class CheckpointRef(AegisModel):
    """检查点位置（附录 B `checkpoint: kafka:task-checkpoints/<task_id>`）。"""

    backend: Literal["memory", "kafka", "redis"] = "memory"
    topic: str = "task-checkpoints"
    key: str | None = None
    raw: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _parse_raw(cls, data: Any) -> Any:
        if isinstance(data, str):
            backend, _, rest = data.partition(":")
            topic, _, key = rest.partition("/")
            return {
                "backend": backend if backend in {"memory", "kafka", "redis"} else "memory",
                "topic": topic or "task-checkpoints",
                "key": key or None,
                "raw": data,
            }
        return data


class AgentTaskContract(AegisModel):
    """智能体任务契约（附录 B 完整结构）。"""

    task_id: str
    type: str
    priority: Priority = Priority.P2
    created_by: str = "orchestrator"
    assignee: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    inputs: TaskInputs = Field(default_factory=TaskInputs)
    constraints: TaskConstraints = Field(default_factory=TaskConstraints)
    steps: list[TaskStep] = Field(default_factory=list)
    review: ReviewPolicy = Field(default_factory=ReviewPolicy)
    outputs: TaskOutputSpec = Field(default_factory=TaskOutputSpec)
    sla: SlaSpec = Field(default_factory=SlaSpec)
    checkpoint: CheckpointRef | None = None
    trace_id: str | None = None
    state: TaskState = TaskState.PENDING
    parent_task_id: str | None = None  # 层级协同：任务分解（§5.6）

    @field_validator("steps")
    @classmethod
    def _index_steps(cls, steps: list[TaskStep]) -> list[TaskStep]:
        for i, step in enumerate(steps):
            step.index = i
        return steps

    @field_validator("type")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", value):
            raise ValidationError(f"非法任务类型: {value}（要求 snake_case，3-64 字符）")
        return value

    # -- 加载 ------------------------------------------------------------------------
    @classmethod
    def from_yaml(cls, source: str | Path) -> AgentTaskContract:
        """从 YAML 文件或字符串加载契约。"""

        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8") if path.exists() else str(source)
        except OSError as exc:
            raise ValidationError(f"无法读取任务契约: {source} ({exc})") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValidationError(f"任务契约 YAML 解析失败: {exc}") from exc
        if not isinstance(data, dict):
            raise ValidationError("任务契约根节点必须是映射")
        try:
            return cls.model_validate(data)
        except Exception as exc:  # pydantic.ValidationError
            raise ValidationError(f"任务契约校验失败: {exc}") from exc

    def step_by_tool(self, tool: str) -> TaskStep | None:
        return next((s for s in self.steps if s.tool == tool), None)

    def deadline_at(self) -> datetime:
        from datetime import timedelta

        return self.created_at + timedelta(seconds=self.constraints.deadline_s)