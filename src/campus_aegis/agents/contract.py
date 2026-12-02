"""任务契约执行器（设计方案 §6.2 / 附录 B）。

契约校验（工具存在性、角色权限、扫描档位、SLA）→ 步骤执行（幂等 + 重试 + 检查点）
→ critic 复核 → 结果与降级链处理。
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.agents.base import AgentContext
from campus_aegis.agents.orchestration.checkpointer import Checkpoint
from campus_aegis.agents.orchestration.critic import CriticVerdict
from campus_aegis.core.errors import ValidationError
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import bind_context, get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel
from campus_aegis.models.task import AgentTaskContract, TaskState, TaskStep

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class StepOutcome(AegisModel):
    """单步执行结果。"""

    index: int
    tool: str
    status: str
    duration_ms: float = 0.0
    idempotency_key: str | None = None
    error: str | None = None
    output_keys: list[str] = Field(default_factory=list)
    simulated: bool = False


class TaskRunResult(AegisModel):
    """契约执行结果（M10 打点对象）。"""

    task_id: str
    type: str
    state: TaskState = TaskState.SUCCEEDED
    agent_role: str | None = None
    priority: str = "P2"
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    duration_ms: float = 0.0
    scheduling_ms: float = 0.0
    steps: list[StepOutcome] = Field(default_factory=list)
    critic: CriticVerdict | None = None
    checkpoint_ids: list[str] = Field(default_factory=list)
    degraded: bool = False
    needs_human: bool = False
    messages: list[str] = Field(default_factory=list)
    outputs: dict[str, Any] = Field(default_factory=dict)
    trace_id: str | None = None
    dry_run: bool = False


class ContractRunner:
    """契约执行器（被编排内核调用）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.tools = container.get("tool_registry") if container is not None else None
        self.checkpointer = container.get("checkpointer") if container is not None else None
        # 注意：不可在此处 get("orchestrator")，否则与编排内核构造形成循环依赖

    @property
    def reliability(self) -> Any | None:
        """可靠性策略（惰性获取，避免与编排内核循环依赖）。"""

        if self.container is None or not self.container.has("orchestrator"):
            return None
        orchestrator = self.container._instances.get("orchestrator")  # noqa: SLF001
        return getattr(orchestrator, "reliability", None)

    # -- 校验 -------------------------------------------------------------------------
    def validate(self, contract: AgentTaskContract, *, strict_tools: bool = True) -> list[str]:
        """契约静态校验，返回告警列表（不通过项抛 ValidationError）。"""

        problems: list[str] = []
        if not contract.steps:
            problems.append("契约缺少 steps")
        if contract.assignee is None:
            problems.append("契约缺少 assignee（执行角色）")
        if strict_tools and self.tools is not None:
            unknown = sorted({s.tool for s in contract.steps if not self.tools.has(s.tool)})
            if unknown:
                raise ValidationError(f"契约引用了未注册的 MCP 工具: {unknown}", detail={"registered": self.tools.names()})
        try:
            _profile = contract.constraints.resolved_scan_profile  # 触发校验
            del _profile
        except ValidationError as exc:
            raise ValidationError(f"扫描策略档非法: {exc.message}") from exc
        if contract.sla.timeout_s < contract.constraints.deadline_s:
            problems.append(f"SLA 超时({contract.sla.timeout_s}s) 小于契约截止({contract.constraints.deadline_s}s)")
        if contract.review.critic == contract.assignee:
            problems.append("critic 与 assignee 为同一角色，无法形成双评")
        if problems:
            logger.warning("契约 %s 校验告警: %s", contract.task_id, problems)
        return problems

    # -- 执行 -------------------------------------------------------------------------
    def run(self, contract: AgentTaskContract, *, dry_run: bool = False, agent: Any | None = None) -> TaskRunResult:
        """执行契约：优先交由角色智能体（ReAct + SOP），否则直接按步骤调用工具。"""

        started = utcnow()
        bind_context(task_id=contract.task_id, trace_id=contract.trace_id, agent=contract.assignee or "-")
        result = TaskRunResult(
            task_id=contract.task_id,
            type=contract.type,
            agent_role=contract.assignee,
            priority=contract.priority.value if hasattr(contract.priority, "value") else str(contract.priority),
            started_at=started,
            trace_id=contract.trace_id,
            dry_run=dry_run,
        )
        self._checkpoint(contract, "running", 0, result)

        if agent is not None:
            context = AgentContext(
                task_id=contract.task_id,
                trace_id=contract.trace_id,
                role=contract.assignee or agent.role.value,
                dry_run=dry_run,
                deadline_at=contract.deadline_at(),
            )
            agent_result = agent.run(contract, context)
            result.steps = [
                StepOutcome(
                    index=i,
                    tool=str(item.get("tool", "")),
                    status=str(item.get("status", "")),
                    duration_ms=float(item.get("duration_ms") or 0.0),
                    idempotency_key=item.get("idempotency_key"),
                    error=item.get("error"),
                    output_keys=sorted((item.get("output") or {}).keys())[:20],
                    simulated=bool(item.get("simulated", False)),
                )
                for i, item in enumerate(agent_result.step_results)
            ]
            result.state = agent_result.status
            result.degraded = agent_result.degraded
            result.needs_human = agent_result.needs_human
            result.messages = list(agent_result.messages)
            result.outputs = agent_result.outputs
        else:
            result.steps = self._run_steps(contract, dry_run=dry_run)
            result.state = self._state_from_steps(result.steps)

        # critic 复核（附录 B review）
        critic = self._get_critic()
        if critic is not None:
            verdict = critic.review(contract.task_id, result, contract.review)
            result.critic = verdict
            if not verdict.agree and verdict.escalation == "escalate_human":
                result.state = TaskState.WAITING_HUMAN
                result.needs_human = True
                result.messages.append("critic 分歧，已升级人工复核")

        self._checkpoint(contract, result.state.value, len(result.steps), result)
        result.finished_at = utcnow()
        result.duration_ms = round((result.finished_at - started).total_seconds() * 1000, 3)
        if result.duration_ms > contract.sla.timeout_s * 1000:
            result.messages.append(f"超出 SLA 超时预算（{result.duration_ms:.0f}ms > {contract.sla.timeout_s * 1000:.0f}ms）")
        logger.info("契约执行完成 task=%s state=%s steps=%d dry_run=%s", contract.task_id, result.state.value, len(result.steps), dry_run)
        return result

    def _run_steps(self, contract: AgentTaskContract, *, dry_run: bool) -> list[StepOutcome]:
        outcomes: list[StepOutcome] = []
        for index, step in enumerate(contract.steps):
            outcomes.append(self._run_step(contract, step, index, dry_run=dry_run))
        return outcomes

    def _run_step(self, contract: AgentTaskContract, step: TaskStep, index: int, *, dry_run: bool) -> StepOutcome:
        key = step.compute_idempotency_key(contract.task_id)
        context_kwargs: dict[str, Any] = {
            "role": contract.assignee,
            "task_id": contract.task_id,
            "step_index": index,
            "trace_id": contract.trace_id,
            "idempotency_key": key,
            "dry_run": dry_run,
            "purpose_tag": contract.type,
        }
        from campus_aegis.agents.mcp.spec import ToolContext

        ctx = ToolContext(**context_kwargs)
        started = utcnow()
        try:
            if self.tools is None:
                raise ValidationError("MCP 工具注册表不可用")
            call = self.tools.simulate(step.tool, step.args, ctx) if dry_run else self.tools.call(step.tool, step.args, ctx)
            outcome = StepOutcome(
                index=index,
                tool=step.tool,
                status=call.status,
                duration_ms=call.duration_ms or 0.0,
                idempotency_key=call.idempotency_key or key,
                error=call.error,
                output_keys=sorted(call.output.keys())[:20],
                simulated=call.simulated,
            )
        except Exception as exc:  # noqa: BLE001
            outcome = StepOutcome(
                index=index,
                tool=step.tool,
                status="denied" if type(exc).__name__ in {"PermissionDeniedError", "QuotaExceededError"} else "failed",
                duration_ms=round((utcnow() - started).total_seconds() * 1000, 3),
                idempotency_key=key,
                error=f"{type(exc).__name__}: {exc}",
            )
        self._checkpoint(contract, "step_done", index, None, extra={"tool": step.tool, "status": outcome.status})
        return outcome

    @staticmethod
    def _state_from_steps(steps: list[StepOutcome]) -> TaskState:
        statuses = {s.status for s in steps}
        if "denied" in statuses:
            return TaskState.WAITING_HUMAN
        if "failed" in statuses:
            return TaskState.FAILED
        return TaskState.SUCCEEDED

    # -- 检查点 -----------------------------------------------------------------------
    def _checkpoint(self, contract: AgentTaskContract, state: str, step_index: int, result: TaskRunResult | None, *, extra: dict[str, Any] | None = None) -> None:
        if self.checkpointer is None:
            return
        checkpoint = Checkpoint(
            checkpoint_id=new_event_id("cp"),
            task_id=contract.task_id,
            state=state,
            step_index=step_index,
            payload={"extra": extra or {}, "steps_done": len(result.steps) if result else step_index},
            backend=self.checkpointer.backend,
        )
        self.checkpointer.save(checkpoint)
        if result is not None:
            result.checkpoint_ids.append(checkpoint.checkpoint_id)

    def _get_critic(self) -> Any:
        if self.container is None:
            return None
        from campus_aegis.agents.orchestration.critic import CriticReview

        agents = self.container.get("agent_registry")
        return CriticReview(agents)