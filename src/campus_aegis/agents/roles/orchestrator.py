"""Orchestrator 编排协调智能体（设计方案 §6.1；方案 B 别名：Supervisor Agent）。

职责：任务分解调度、资源仲裁、critic 复核、人在环升级。SLA：调度 ≤200ms。
注：编排内核实现见 `agents.orchestration.state_machine`；本角色负责"智能体侧"的决策与仲裁。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.models.task import AgentTaskContract, TaskStep


class OrchestratorAgent(AgentBase):
    role = AgentRoleCode.ORCHESTRATOR
    alias = "Supervisor Agent"
    responsibilities = (
        "任务分解与调度（顺序/并行/层级/辩论四种协同模式）",
        "资源仲裁与优先级队列（调度 ≤200ms）",
        "critic 复核与分歧仲裁",
        "人在环升级与降级链兜底（智能体→规则引擎→人工工单）",
    )
    default_tools = ("task.dispatch", "queue.priority", "casbin.decide", "memory.episodic.search", "notify.post_brief")
    sla = {"scheduling_ms": 200, "design_ref": "§6.1 / §6.2"}
    design_ref = "§6.1 / §6.2"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：检索历史情景 → 分解子任务 → 下发 → critic 复核。"""

        if contract.steps:
            return list(contract.steps)
        return [
            TaskStep(tool="memory.episodic.search", args={"query": contract.type, "top_k": 5}, risk_level="read"),
            TaskStep(tool="task.dispatch", args={"contract": {"type": contract.type}}, risk_level="write"),
            TaskStep(tool="casbin.decide", args={"subject": contract.assignee or "agent", "action": "execute"}, risk_level="read"),
        ]

    def arbitrate(self, verdicts: list[dict[str, Any]]) -> dict[str, Any]:
        """分歧仲裁：多数一致则采纳，否则升级人工（§5.6 辩论模式）。"""

        if not verdicts:
            return {"decision": "escalate_human", "reason": "无复核结论"}
        agree = sum(1 for v in verdicts if v.get("agree"))
        if agree * 2 > len(verdicts):
            return {"decision": "accept", "agree_ratio": round(agree / len(verdicts), 3)}
        return {"decision": "escalate_human", "agree_ratio": round(agree / len(verdicts), 3)}

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["scheduling_budget_ms"] = self.sla["scheduling_ms"]
        return base