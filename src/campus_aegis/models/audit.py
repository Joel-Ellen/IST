"""审计与溯源模型（设计方案 §5.9 防篡改审计链 M19 / §6.4 智能体行为审计）。

审计对象：安全事件、智能体推理轨迹（Agent Trajectory）、MCP 工具调用参数、零信任处置指令。
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import Field

from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import Json
from campus_aegis.models.base import AegisModel


class AuditCategory(str, Enum):
    SECURITY_EVENT = "security_event"
    AGENT_TRAJECTORY = "agent_trajectory"
    TOOL_INVOCATION = "tool_invocation"
    LLM_CALL = "llm_call"
    RESPONSE_COMMAND = "response_command"
    APPROVAL_DECISION = "approval_decision"
    API_ACCESS = "api_access"
    PII_QUERY = "pii_query"  # 目的限定查询审计（§5.9）
    CONFIG_CHANGE = "config_change"
    CHAIN_INTEGRITY = "chain_integrity"  # 一致性校验结果


class AuditRecord(AegisModel):
    """审计记录（哈希链 + immudb Merkle 包含证明）。"""

    record_id: str
    ts: datetime = Field(default_factory=utcnow)
    category: AuditCategory
    actor: str  # 智能体角色 / 服务账号 / 用户
    action: str
    target: str | None = None
    params_masked: Json = Field(default_factory=dict)  # 经 Presidio 脱敏后的全参数
    result_digest: str | None = None
    trace_id: str | None = None
    task_id: str | None = None
    incident_id: str | None = None
    severity: Literal["info", "notice", "warning", "critical"] = "info"
    prev_hash: str = "0" * 64
    record_hash: str | None = None
    immudb_index: int | None = None
    proof: InclusionProof | None = None
    tamper_detected: bool = False

    def canonical_payload(self) -> str:
        """规范化序列化（哈希输入，字段顺序固定）。"""

        payload = {
            "record_id": self.record_id,
            "ts": self.ts.isoformat(),
            "category": self.category.value,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "params_masked": self.params_masked,
            "result_digest": self.result_digest,
            "trace_id": self.trace_id,
            "task_id": self.task_id,
            "prev_hash": self.prev_hash,
        }
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def compute_hash(self) -> str:
        self.record_hash = hashlib.sha256(self.canonical_payload().encode("utf-8")).hexdigest()
        return self.record_hash


class InclusionProof(AegisModel):
    """Merkle 包含证明（immudb，§5.9）。"""

    leaf: str
    root: str
    index: int
    siblings: list[str] = Field(default_factory=list)
    verified: bool = False
    verified_at: datetime | None = None


class AgentTrajectoryStep(AegisModel):
    """智能体推理轨迹单步（支持逐跳回放，§5.9）。"""

    step_index: int
    kind: Literal["reason", "tool_call", "llm_call", "handoff", "critic", "human"] = "reason"
    tool: str | None = None
    input_digest: str | None = None
    output_digest: str | None = None
    params_masked: Json = Field(default_factory=dict)
    taint: Literal["trusted", "untrusted"] = "trusted"
    started_at: datetime = Field(default_factory=utcnow)
    duration_ms: float | None = None
    idempotency_key: str | None = None


class AgentTrajectory(AegisModel):
    """智能体轨迹（任务契约 + 检查点 + 模型输入输出摘要 + 工具全参数）。"""

    trajectory_id: str
    agent_role: str
    task_id: str
    trace_id: str | None = None
    steps: list[AgentTrajectoryStep] = Field(default_factory=list)
    checkpoint_ids: list[str] = Field(default_factory=list)
    model_name: str | None = None
    prompt_digest: str | None = None
    completion_digest: str | None = None
    guardrail_hits: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    outcome: Literal["succeeded", "failed", "timeout", "degraded", "cancelled"] | None = None

    def append(self, step: AgentTrajectoryStep) -> AgentTrajectoryStep:
        step.step_index = len(self.steps)
        self.steps.append(step)
        return step

    def digest(self) -> str:
        raw = json.dumps(
            [s.model_dump(mode="json") for s in self.steps], ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


AuditRecord.model_rebuild()