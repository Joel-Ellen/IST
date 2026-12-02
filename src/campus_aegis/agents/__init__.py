"""L6 智能体协同层（设计方案 §6 T6：6 角色 + 编排内核 + MCP 工具 + 记忆 + 护栏）。"""

from campus_aegis.agents.base import AgentBase, AgentContext, AgentResult
from campus_aegis.agents.contract import ContractRunner, StepOutcome, TaskRunResult
from campus_aegis.agents.guardrails import ActionQuota, AgentGuardrails, DualSignPolicy
from campus_aegis.agents.registry import AGENTS, build_agent_registry

__all__ = [
    "AgentBase",
    "AgentContext",
    "AgentResult",
    "ContractRunner",
    "StepOutcome",
    "TaskRunResult",
    "AgentGuardrails",
    "ActionQuota",
    "DualSignPolicy",
    "AGENTS",
    "build_agent_registry",
]