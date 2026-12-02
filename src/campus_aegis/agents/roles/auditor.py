"""Auditor 审计智能体（设计方案 §6.1；方案 B 别名：RAG & Audit Agent）。

职责：审计对账、合规检查、报告生成、智能体行为监督（可熔断越权角色）。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.models.task import AgentTaskContract, TaskStep


class AuditorAgent(AgentBase):
    role = AgentRoleCode.AUDITOR
    alias = "RAG & Audit Agent"
    responsibilities = (
        "审计链对账与一致性校验（immudb Merkle 证明，M19）",
        "合规检查（数安法/个保法/GB-T 35273/高校分类分级）",
        "报告生成（双渲染引擎 + 降级，M18）与月度验收报告",
        "智能体行为实时监督与越权熔断（§6.4 第 5 项）",
    )
    default_tools = (
        "audit.verify_chain",
        "immudb.append_trajectory",
        "presidio.mask",
        "report.generate",
        "graphrag.query",
        "notify.post_brief",
        "forensic.check_chain_of_custody",
    )
    sla = {"daily_report": True, "realtime_supervision": True, "design_ref": "§6.1"}
    design_ref = "§5.9 / §6.1"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：慢路径可解释卡片 → 审计归档 → 报告渲染 → 通报（§6.6 慢路径）。"""

        if contract.steps:
            return list(contract.steps)
        return [
            TaskStep(tool="graphrag.investigation_card", args={"sections": 4, "citation_verify": True}, risk_level="read"),
            TaskStep(tool="immudb.append_trajectory", args={"include": ["agent_trace", "mcp_params"]}, risk_level="write"),
            TaskStep(tool="audit.verify_chain", args={}, risk_level="read"),
            TaskStep(tool="report.generate", args={"type": "incident_investigation", "renderer": "auto"}, risk_level="write"),
            TaskStep(tool="notify.post_brief", args={"channel": "soc_dashboard"}, risk_level="write"),
        ]

    def supervise(self) -> dict[str, Any]:
        """实时监督越权模式（PII 越权查询、异常高频扫描）并可熔断角色。"""

        if self.container is None:
            return {"status": "no_container"}
        guardrails = self.container.get("guardrails")
        return {"guardrails": guardrails.stats(), "audit_chain": self.container.get("audit_chain").stats()}

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["audit_required"] = True
        return base