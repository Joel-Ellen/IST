"""编排内核（设计方案 §6.2：状态机 + 检查点 + 资源仲裁 + critic 复核）。

框架阶段：`MemoryStateGraphOrchestrator` 提供可运行的顺序/并行/层级编排与可靠性工程；
生产：`LangGraphOrchestrator`（StateGraph 节点=智能体/工具，边=条件转移，支持并行分支、
子图、中断恢复，状态快照持久化于 Redis/Kafka Checkpointer）。
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any

from campus_aegis.agents.memory.episodic import EpisodicMemory
from campus_aegis.agents.memory.semantic import SemanticMemory
from campus_aegis.agents.memory.working import WorkingMemory
from campus_aegis.agents.orchestration.critic import CriticReview
from campus_aegis.agents.orchestration.queue import PriorityTaskQueue
from campus_aegis.agents.orchestration.reliability import ReliabilityPolicy
from campus_aegis.core.config import Settings
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import emit as emit_metric
from campus_aegis.models.task import AgentTaskContract, TaskState

if TYPE_CHECKING:  # pragma: no cover
    # 延迟导入以打破 contract <-> orchestration 的循环依赖
    from campus_aegis.agents.contract import ContractRunner, TaskRunResult
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class Orchestrator(ABC):
    """编排内核接口（§6.1 Orchestrator 角色 / §6.2）。"""

    backend: str = "abstract"

    @abstractmethod
    def submit(self, contract: AgentTaskContract | dict[str, Any], *, dry_run: bool = False) -> TaskRunResult: ...

    @abstractmethod
    def submit_many(
        self,
        contracts: Iterable[AgentTaskContract],
        *,
        dry_run: bool = False,
        parallel: bool = False,
        parallelism: int | None = None,
    ) -> list[TaskRunResult]: ...

    @abstractmethod
    def stats(self) -> dict[str, Any]: ...


class MemoryStateGraphOrchestrator(Orchestrator):
    """内存状态机编排器（框架默认实现）。"""

    backend = "memory"

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings: Settings | None = container.settings if container is not None else None
        self.queue = PriorityTaskQueue()
        self.reliability = ReliabilityPolicy(
            max_retry=settings.agents.max_retry if settings else 3,
            backoff_base_s=settings.agents.retry_backoff_base_s if settings else 0.5,
            subagent_timeout_s=settings.agents.subagent_timeout_s if settings else 3.0,
            backup_worker_switch_s=settings.agents.backup_worker_switch_s if settings else 3.0,
            chain=settings.agents.degradation_chain if settings else None,
        )
        self.critic = CriticReview(container.get("agent_registry") if container is not None else None)
        from campus_aegis.agents.contract import ContractRunner  # 局部导入：打破循环依赖

        self.runner: ContractRunner = ContractRunner(container)
        self.memory_working = WorkingMemory()
        self.memory_episodic = EpisodicMemory()
        self.memory_semantic = SemanticMemory(container)
        self.scheduling_budget_ms = settings.agents.scheduling_budget_ms if settings else 200
        self._results: list[TaskRunResult] = []
        self._agents = container.get("agent_registry") if container is not None else None

    # -- 提交 -------------------------------------------------------------------------
    def submit(self, contract: AgentTaskContract | dict[str, Any], *, dry_run: bool = False) -> TaskRunResult:
        """提交单个任务契约并同步执行（调度预算 ≤200ms 打点）。"""

        task = self._coerce(contract)
        t0 = time.perf_counter()
        problems = self.runner.validate(task, strict_tools=not dry_run)
        self.queue.push(task)
        scheduling_ms = (time.perf_counter() - t0) * 1000
        emit_metric("m10.scheduling_ms", scheduling_ms, unit="ms", labels={"type": task.type}, trace_id=task.trace_id)
        if scheduling_ms > self.scheduling_budget_ms:
            logger.warning("调度超预算: %.1fms > %dms（task=%s）", scheduling_ms, self.scheduling_budget_ms, task.task_id)

        agent = self._resolve_agent(task)
        try:
            result = self.runner.run(task, dry_run=dry_run, agent=agent)
        finally:
            self.queue.remove(task.task_id)
        result.scheduling_ms = round(scheduling_ms, 3)
        if problems:
            result.messages.extend(problems)
        self._remember(task, result)
        self._results.append(result)
        self.memory_working.put(task.task_id, "result", result.to_json_dict())
        emit_metric(
            "m10.task_success",
            1.0 if result.state in {TaskState.SUCCEEDED, TaskState.WAITING_HUMAN} else 0.0,
            labels={"type": task.type, "state": result.state.value, "role": task.assignee or "-"},
            trace_id=task.trace_id,
        )
        return result

    def submit_many(
        self,
        contracts: Iterable[AgentTaskContract],
        *,
        dry_run: bool = False,
        parallel: bool = False,
        parallelism: int | None = None,
    ) -> list[TaskRunResult]:
        """批量提交（并行分支：多校区分片场景，§5.6）。"""

        items = list(contracts)
        if not parallel:
            return [self.submit(c, dry_run=dry_run) for c in items]
        results: list[TaskRunResult] = []
        workers = min(parallelism or 8, len(items))
        if workers < 1:
            raise ValueError("parallelism 必须大于 0")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self.submit, c, dry_run=dry_run): c for c in items}
            for future in as_completed(futures):
                results.append(future.result())
        return results

    # -- 协同模式（§5.6：顺序 / 并行 / 层级 / 辩论）----------------------------------------
    def run_sequential(self, contracts: Iterable[AgentTaskContract], *, dry_run: bool = False) -> list[TaskRunResult]:
        return self.submit_many(contracts, dry_run=dry_run, parallel=False)

    def run_parallel(self, contracts: Iterable[AgentTaskContract], *, dry_run: bool = False) -> list[TaskRunResult]:
        return self.submit_many(contracts, dry_run=dry_run, parallel=True)

    def run_hierarchical(self, parent: AgentTaskContract, children: Iterable[AgentTaskContract], *, dry_run: bool = False) -> dict[str, Any]:
        """层级协同：父任务分解为子任务（附录 A `NEXT_STEP` 边）。"""

        parent_result = self.submit(parent, dry_run=dry_run)
        child_results = self.submit_many(children, dry_run=dry_run, parallel=True)
        return {
            "parent": parent_result.task_id,
            "children": [r.task_id for r in child_results],
            "child_states": [r.state.value for r in child_results],
            "all_succeeded": all(r.state == TaskState.SUCCEEDED for r in child_results),
        }

    def run_debate(self, contract: AgentTaskContract, *, roles: tuple[str, str] = ("sentinel", "assessor"), dry_run: bool = True) -> dict[str, Any]:
        """辩论模式：两角色互评 + critic 仲裁（§5.6）。"""

        outcomes: dict[str, Any] = {}
        for role in roles:
            variant = contract.model_copy(deep=True)
            variant.assignee = role
            variant.task_id = f"{contract.task_id}-{role}"
            outcomes[role] = self.submit(variant, dry_run=dry_run).to_json_dict()
        verdict = self.critic.review(contract.task_id, outcomes.get(roles[0], {}), contract.review)
        return {"debate": outcomes, "arbitration": verdict.to_json_dict()}

    # -- 巡检计划生成（§5.6 / M17）--------------------------------------------------------
    def build_patrol_dag(self, *, targets: Iterable[str], high_risk: Iterable[str] = (), changed: Iterable[str] = ()) -> dict[str, Any]:
        """生成周期巡检 DAG：全量周巡 + 高危日巡 + 变更即巡。"""

        targets = list(targets)
        high_risk = list(high_risk)
        changed = list(changed)
        return {
            "full_weekly": {"targets": len(targets), "profile": "L2", "cron": "0 2 * * 0"},
            "high_risk_daily": {"targets": len(high_risk), "profile": "L1", "cron": "0 3 * * *"},
            "on_change": {"targets": len(changed), "profile": "L1", "trigger": "dhcp_or_traffic_change"},
            "coverage_target": self.container.settings.scan.total_coverage_target if self.container else 12000,
            "design_ref": "§5.6 / §5.2.1",
        }

    # -- 内部 -------------------------------------------------------------------------
    def _coerce(self, contract: AgentTaskContract | dict[str, Any]) -> AgentTaskContract:
        if isinstance(contract, AgentTaskContract):
            return contract
        return AgentTaskContract.model_validate(contract)

    def _resolve_agent(self, contract: AgentTaskContract) -> Any | None:
        if self._agents is None or contract.assignee is None:
            return None
        try:
            return self._agents.instance(contract.assignee, self.container)
        except KeyError:
            logger.warning("未注册角色 %s，回退为直接步骤执行", contract.assignee)
            return None

    def _remember(self, contract: AgentTaskContract, result: TaskRunResult) -> None:
        from campus_aegis.agents.memory.episodic import EpisodeRecord

        self.memory_episodic.remember(
            EpisodeRecord(
                episode_id=f"ep-{result.task_id}",
                kind="task",
                summary=f"{contract.type} by {contract.assignee} → {result.state.value}",
                tags=[contract.type, contract.assignee or "unassigned", result.state.value],
                incident_id=contract.inputs.incident_id,
                outcome=result.state.value,
                effectiveness=1.0 if result.state == TaskState.SUCCEEDED else 0.0,
                evidence_ids=result.checkpoint_ids[:10],
            )
        )

    def results(self) -> list[TaskRunResult]:
        return list(self._results)

    def stats(self) -> dict[str, Any]:
        states: dict[str, int] = {}
        for result in self._results:
            states[result.state.value] = states.get(result.state.value, 0) + 1
        total = len(self._results) or 1
        succeeded = states.get(TaskState.SUCCEEDED.value, 0)
        return {
            "backend": self.backend,
            "tasks": len(self._results),
            "states": states,
            "success_rate": round(succeeded / total, 4),
            "queue_len": len(self.queue),
            "reliability": self.reliability.stats(),
            "episodic": self.memory_episodic.stats(),
            "scheduling_budget_ms": self.scheduling_budget_ms,
        }


class LangGraphOrchestrator(Orchestrator):
    """LangGraph StateGraph 编排器（生产实现占位，§6.2 / §9）。"""

    backend = "langgraph"

    def __init__(self, container: ServiceContainer) -> None:
        self.container = container
        self._fallback = MemoryStateGraphOrchestrator(container)

    def build_graph(self) -> Any:
        """TODO(§6.2): 构造 StateGraph（节点=智能体/工具，边=条件转移），挂载 Checkpointer。"""

        raise NotImplementedCapabilityError("LangGraphOrchestrator.build_graph", "§6.2 / §9 LangGraph")

    def submit(self, contract: AgentTaskContract | dict[str, Any], *, dry_run: bool = False) -> TaskRunResult:
        logger.warning("LangGraph 编排器未实现，回退内存状态机（§6.2）")
        return self._fallback.submit(contract, dry_run=dry_run)

    def submit_many(
        self,
        contracts: Iterable[AgentTaskContract],
        *,
        dry_run: bool = False,
        parallel: bool = False,
        parallelism: int | None = None,
    ) -> list[TaskRunResult]:
        return self._fallback.submit_many(
            contracts,
            dry_run=dry_run,
            parallel=parallel,
            parallelism=parallelism,
        )

    def stats(self) -> dict[str, Any]:
        return {**self._fallback.stats(), "backend": self.backend}


def build_orchestrator(container: ServiceContainer | None = None) -> Orchestrator:
    settings = container.settings if container is not None else None
    backend = settings.agents.orchestrator_backend if settings else "memory"
    if backend == "langgraph" and container is not None:
        return LangGraphOrchestrator(container)
    return MemoryStateGraphOrchestrator(container)
