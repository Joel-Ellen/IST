"""Sentinel 狩猎智能体（设计方案 §6.1；方案 B 别名：Threat Hunting Agent）。

职责：告警分诊、异常复核、威胁狩猎、攻击链重建、定级。
SLA：分诊 ≤60s；3 跳子图查询 ≤300ms。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.models.task import AgentTaskContract, TaskStep


class SentinelAgent(AgentBase):
    role = AgentRoleCode.SENTINEL
    alias = "Threat Hunting Agent"
    responsibilities = (
        "告警分诊与异常复核（误报预算 ≤200 条/日）",
        "三级检测结果关联与攻击链重建（HSG ≥3 战术阶段）",
        "长窗 APT/慢速攻击狩猎（假设驱动取证查询）",
        "事件定级与可解释调查卡片请求",
    )
    default_tools = (
        "suricata.stream",
        "detection.attack_mapping",
        "provenance.kairos_anomaly_edges",
        "provenance.unicorn_sketch",
        "detection.hsg_correlate",
        "hunting.query",
        "graph.subgraph_enrich",
        "cypher.query",
        "incident.report",
        "graphrag.investigation_card",
    )
    sla = {"triage_seconds": 60, "subgraph_3hop_ms": 300, "design_ref": "§6.1"}
    design_ref = "§5.5 / §6.1"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：子图富化 → ATT&CK 映射 → 溯源异常边 → HSG 关联 → 卡片 → 事件报告（§6.6）。"""

        if contract.steps:
            return list(contract.steps)
        return [
            TaskStep(tool="graph.subgraph_enrich", args={"hops": 2, "include": ["space", "owner", "cve", "door_access"]}, risk_level="read"),
            TaskStep(tool="detection.attack_mapping", args={"source": ["rule_tag", "attackg", "llm"]}, risk_level="read"),
            TaskStep(tool="provenance.kairos_anomaly_edges", args={"window": "30d"}, risk_level="read"),
            TaskStep(tool="detection.hsg_correlate", args={"min_phases": 3, "theta_apt": 0.75}, risk_level="read"),
            TaskStep(tool="graphrag.investigation_card", args={"sections": 4, "citation_verify": True}, risk_level="read"),
            TaskStep(tool="incident.report", args={"push": ["soc_dashboard", "workbench"]}, risk_level="write"),
        ]

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["triage_budget_s"] = self.sla["triage_seconds"]
        return base