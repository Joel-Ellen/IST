"""MCP 工具规格（设计方案 §6.3：带 schema、权限标签、风险等级、速率配额）。"""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum
from typing import Any, Literal

from pydantic import Field

from campus_aegis.models.base import AegisModel


class RiskLevel(str, Enum):
    """工具风险等级（决定审批与配额策略，§6.4）。"""

    READ = "read"
    WRITE = "write"
    HIGH_RISK = "high_risk"  # 隔离/冻结/断网：仅 Responder 且受审批矩阵约束


class McpToolSpec(AegisModel):
    """工具声明。"""

    name: str
    title: str
    description: str
    domain: str  # passive / active_probe / graph / detection / risk / llm / response / audit / notify / forensic / task
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.READ
    permission_tags: list[str] = Field(default_factory=list)  # 与 casbin 策略客体/动作对应
    allowed_roles: list[str] = Field(default_factory=list)  # 空表示所有智能体角色可用
    rate_quota_per_min: int = 600
    sandbox_required: bool = False  # PoC/探测类必须在受限 Docker 沙箱内执行
    idempotent: bool = True
    untrusted_output: bool = False  # 输出含外部内容 → 需污点标记与围栏
    timeout_s: float = 30.0
    design_ref: str = "§6.3"
    implemented: bool = False  # 框架阶段：False 表示占位
    handler_path: str | None = None  # 运行期绑定的处理函数标识

    model_config = AegisModel.model_config

    def allows_role(self, role: str | None) -> bool:
        return not self.allowed_roles or (role in self.allowed_roles)


class ToolCallResult(AegisModel):
    """工具调用结果（全参数留痕入审计链，§5.9）。"""

    tool: str
    status: Literal["succeeded", "failed", "simulated", "not_implemented", "denied"] = "succeeded"
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    duration_ms: float | None = None
    idempotency_key: str | None = None
    taint: Literal["trusted", "untrusted"] = "trusted"
    audit_record_id: str | None = None
    simulated: bool = False


class ToolContext(AegisModel):
    """工具调用上下文（角色、任务、链路、幂等键、dry-run）。"""

    role: str | None = None
    task_id: str | None = None
    step_index: int | None = None
    trace_id: str | None = None
    idempotency_key: str | None = None
    dry_run: bool = False
    purpose_tag: str | None = None  # 目的限定（§5.9 PII 查询）
    extra: dict[str, Any] = Field(default_factory=dict)


ToolHandler = Callable[..., ToolCallResult]