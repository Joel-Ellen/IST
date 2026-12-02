"""智能体基类与 ReAct 执行骨架（设计方案 §6.1 实现范式 / §6.2 编排内核）。

实现范式：ReAct 工具循环 + 角色 SOP（MetaGPT 式）+ AutoGen/CrewAI 协作模式按需；
状态与检查点由编排内核管理（框架阶段为内存实现，生产接 LangGraph + Redis/Kafka Checkpointer）。
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.agents.mcp.spec import ToolCallResult, ToolContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import bind_context, get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.audit import AgentTrajectory, AgentTrajectoryStep
from campus_aegis.models.base import AegisModel
from campus_aegis.models.task import AgentTaskContract, TaskState, TaskStep

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class AgentContext(AegisModel):
    """单次执行的上下文。"""

    task_id: str
    trace_id: str | None = None
    role: str
    dry_run: bool = False
    deadline_at: datetime | None = None
    memory_scope: str = "task"
    extra: dict[str, Any] = Field(default_factory=dict)


class AgentResult(AegisModel):
    """智能体执行结果（写入任务契约输出与审计链）。"""

    agent_role: str
    task_id: str
    status: TaskState = TaskState.SUCCEEDED
    outputs: dict[str, Any] = Field(default_factory=dict)
    step_results: list[dict[str, Any]] = Field(default_factory=list)
    confidence: float = 0.0
    evidence_ids: list[str] = Field(default_factory=list)
    trajectory_id: str | None = None
    duration_ms: float | None = None
    degraded: bool = False
    needs_human: bool = False
    messages: list[str] = Field(default_factory=list)


class AgentBase(ABC):
    """智能体角色基类。

    子类需声明：`role`（代号）、`alias`（方案 B 别名）、`responsibilities`、`default_tools`、`sla`，
    并实现 `plan()`（角色 SOP）与 `reflect()`（critic 前的自评）。
    """

    role: AgentRoleCode = AgentRoleCode.ORCHESTRATOR
    alias: str = ""  # 方案 B 命名别名（§6.1）
    responsibilities: tuple[str, ...] = ()
    default_tools: tuple[str, ...] = ()
    sla: dict[str, Any] = {}
    design_ref: str = "§6.1"

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.tools = container.get("tool_registry") if container is not None else None
        self.guardrails = container.get("guardrails") if container is not None else None
        self.audit = container.get("audit_chain") if container is not None else None
        self.memory_working = container.get("orchestrator").memory_working if container is not None else None

    # -- 角色定义 ---------------------------------------------------------------------
    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "role": cls.role.value,
            "alias": cls.alias,
            "responsibilities": list(cls.responsibilities),
            "default_tools": list(cls.default_tools),
            "sla": cls.sla,
            "design_ref": cls.design_ref,
        }

    # -- SOP 与规划 -------------------------------------------------------------------
    @abstractmethod
    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """角色 SOP：把任务契约展开为可执行步骤（可重排/补充/裁剪）。"""

    def reflect(self, contract: AgentTaskContract, results: Sequence[ToolCallResult], context: AgentContext) -> dict[str, Any]:
        """自评（ReAct 的 Observation→Thought）：规则汇总 + 可选 LLM 辅助评估（§6.1/§6.2）。

        LLM 辅助受 ``agents.llm_assist`` 控制，默认关闭（保持确定性测试）。开启后：
        - 提示词含脱敏后的工具结果摘要，要求输出 ``{assessment, risk_level, citations}``；
        - 引用由网关逐条核验（§5.7.2）；核验失败 → 结果标记 ``needs_human``；
        - LLM 只产出建议与草稿，不触发任何处置（§5.7.3 硬约束）；
        - 调用失败按降级链回退到规则自评，不阻断任务。
        """

        statuses = [r.status for r in results]
        summary: dict[str, Any] = {
            "steps": len(results),
            "succeeded": statuses.count("succeeded"),
            "simulated": statuses.count("simulated"),
            "not_implemented": statuses.count("not_implemented"),
            "failed": statuses.count("failed"),
            "denied": statuses.count("denied"),
        }
        llm = self._llm_reflect(contract, results, summary)
        if llm is not None:
            summary["llm_assessment"] = llm["assessment"]
            summary["llm_risk_level"] = llm["risk_level"]
            summary["citations_verified"] = llm["citations_verified"]
            if llm["citations_verified"] is False:
                summary["needs_human"] = True
        return summary

    def _llm_reflect(self, contract: AgentTaskContract, results: Sequence[ToolCallResult],
                     summary: dict[str, Any]) -> dict[str, Any] | None:
        """可选 LLM 自评（返回 None 表示未启用或已降级）。"""

        if self.container is None:
            return None
        settings = getattr(self.container, "settings", None)
        if settings is None or not getattr(settings.agents, "llm_assist", False):
            return None
        # 自评输出只写入任务输出（建议与草稿），从不触发处置动作；
        # 高危动作仍需经审批矩阵与 PEP 执行链（§5.7.3 / §5.8.3）。
        payload = {
            "task_id": contract.task_id,
            "type": contract.type,
            "role": self.role.value,
            "tool_results": [
                {"tool": r.tool, "status": r.status, "error": r.error} for r in results
            ],
            "step_summary": summary,
            "available_evidence_ids": [r.idempotency_key for r in results if r.idempotency_key],
        }
        prompt = (
            "你是校园安全智能体的自评模块。基于以下已脱敏的任务与工具结果，输出 JSON：\n"
            '{"assessment": "<不超过 200 字的中文评估>", "risk_level": "none|low|medium|high", '
            '"citations": [{"type": "evidence", "ref": "<evidence id>", "excerpt": "<片段>"}]}\n'
            "要求：assessment 中每条事实性判断都必须有 citations 支撑；引用只能使用 available_evidence_ids 中的值；"
            "没有可用证据时必须给出空 citations 且不陈述事实性结论。\n"
            f"输入：{json.dumps(payload, ensure_ascii=False, sort_keys=True)}"
        )
        try:
            response = self.container.get("llm_gateway").call(
                prompt,
                schema={"assessment": None, "risk_level": None, "citations": None},
                purpose="agent_reflection",
                untrusted=True,
            )
        except Exception as exc:  # 降级链：LLM 不可用不影响任务本身
            logger.warning("LLM 自评降级为规则自评 task=%s err=%s", contract.task_id, exc)
            return None
        output = response.output if isinstance(response.output, dict) else {}
        risk = str(output.get("risk_level", "")).lower()
        return {
            "assessment": str(output.get("assessment", ""))[:1000],
            "risk_level": risk if risk in {"none", "low", "medium", "high"} else "unknown",
            "citations_verified": response.citations_verified,
        }

    # -- 执行 -------------------------------------------------------------------------
    def run(self, contract: AgentTaskContract, context: AgentContext | None = None) -> AgentResult:
        """ReAct 工具循环：plan → (act → observe)* → reflect → finalize。"""

        ctx = context or AgentContext(task_id=contract.task_id, trace_id=contract.trace_id, role=self.role.value)
        bind_context(trace_id=ctx.trace_id, task_id=contract.task_id, agent=self.role.value)
        trajectory = AgentTrajectory(
            trajectory_id=new_event_id("traj"),
            agent_role=self.role.value,
            task_id=contract.task_id,
            trace_id=ctx.trace_id,
            model_name=None,
        )
        started = time.perf_counter()
        steps = self.plan(contract, ctx) or list(contract.steps)
        results: list[ToolCallResult] = []
        messages: list[str] = []

        if self.guardrails is not None:
            self.guardrails.assert_role_enabled(self.role.value)

        for index, step in enumerate(steps):
            tool_ctx = ToolContext(
                role=self.role.value,
                task_id=contract.task_id,
                step_index=index,
                trace_id=ctx.trace_id,
                idempotency_key=step.compute_idempotency_key(contract.task_id),
                dry_run=ctx.dry_run,
                purpose_tag=contract.type,
            )
            trajectory.append(
                AgentTrajectoryStep(
                    step_index=index,
                    kind="tool_call",
                    tool=step.tool,
                    params_masked={"args": step.args},
                    idempotency_key=tool_ctx.idempotency_key,
                )
            )
            try:
                result = (
                    self.tools.simulate(step.tool, step.args, tool_ctx)
                    if ctx.dry_run or self.tools is None
                    else self.tools.call(step.tool, step.args, tool_ctx)
                )
            except Exception as exc:  # noqa: BLE001 - 单步失败按 on_error 策略处理
                logger.warning("步骤失败 task=%s step=%d tool=%s err=%s", contract.task_id, index, step.tool, exc)
                result = ToolCallResult(tool=step.tool, status="failed", error=str(exc), idempotency_key=tool_ctx.idempotency_key)
                if step.on_error == "abort":
                    messages.append(f"步骤 {index} 失败并终止: {exc}")
                    results.append(result)
                    break
                if step.on_error == "degrade":
                    messages.append(f"步骤 {index} 失败，进入降级链（规则引擎/人工工单）")
            result.duration_ms = result.duration_ms if result.duration_ms is not None else 0.0
            results.append(result)
            trajectory.steps[-1].output_digest = str(result.status)
            trajectory.steps[-1].duration_ms = result.duration_ms
            if result.status == "denied":
                messages.append(f"步骤 {index} 被护栏拒绝: {result.error}")

        summary = self.reflect(contract, results, ctx)
        status = self._decide_status(results, contract)
        result = AgentResult(
            agent_role=self.role.value,
            task_id=contract.task_id,
            status=status,
            outputs={"summary": summary, "contract_outputs": contract.outputs.include},
            step_results=[r.to_json_dict() for r in results],
            confidence=self._confidence(results),
            evidence_ids=[r.idempotency_key for r in results if r.idempotency_key],
            trajectory_id=trajectory.trajectory_id,
            duration_ms=round((time.perf_counter() - started) * 1000, 3),
            degraded=any(r.status in {"failed", "not_implemented"} for r in results),
            needs_human=status in {TaskState.FAILED, TaskState.WAITING_HUMAN} or bool(summary.get("needs_human")),
            messages=messages + (["LLM 自评引用核验未通过，转人工复核"] if summary.get("citations_verified") is False else []),
        )
        trajectory.finished_at = utcnow()
        trajectory.outcome = _outcome_of(status)
        self._archive_trajectory(trajectory)
        logger.info("智能体 %s 执行完成 task=%s status=%s steps=%d", self.role.value, contract.task_id, status.value, len(results))
        return result

    # -- 内部 -------------------------------------------------------------------------
    def _decide_status(self, results: Sequence[ToolCallResult], contract: AgentTaskContract) -> TaskState:
        if not results:
            return TaskState.SUCCEEDED
        if any(r.status == "denied" for r in results):
            return TaskState.WAITING_HUMAN
        if any(r.status == "failed" for r in results):
            return TaskState.FAILED
        if all(r.status in {"simulated", "not_implemented"} for r in results):
            return TaskState.SUCCEEDED  # dry-run / 框架阶段：视为契约可执行
        return TaskState.SUCCEEDED

    @staticmethod
    def _confidence(results: Sequence[ToolCallResult]) -> float:
        if not results:
            return 0.0
        good = sum(1 for r in results if r.status in {"succeeded", "simulated"})
        return round(good / len(results), 3)

    def _archive_trajectory(self, trajectory: AgentTrajectory) -> None:
        """智能体轨迹入审计链（§5.9 / §6.4 全行为审计与可回放）。"""

        if self.audit is None:
            return
        try:
            self.audit.append(
                category="agent_trajectory",
                actor=self.role.value,
                action="trajectory_archive",
                target=trajectory.task_id,
                params={
                    "trajectory_id": trajectory.trajectory_id,
                    "steps": len(trajectory.steps),
                    "digest": trajectory.digest(),
                    "outcome": trajectory.outcome,
                },
                trace_id=trajectory.trace_id,
                task_id=trajectory.task_id,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("轨迹归档失败: %s", exc)

def _outcome_of(status: TaskState) -> str:
    """任务状态 → 轨迹结局标签。"""

    return {
        TaskState.SUCCEEDED: "succeeded",
        TaskState.FAILED: "failed",
        TaskState.TIMEOUT: "timeout",
        TaskState.DEGRADED: "degraded",
        TaskState.CANCELLED: "cancelled",
        TaskState.WAITING_HUMAN: "succeeded",
        TaskState.WAITING_CRITIC: "succeeded",
    }.get(status, "succeeded")