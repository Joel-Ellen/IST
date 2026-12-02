"""Assessor 评估智能体（设计方案 §6.1；方案 B 别名：Vuln & Config Agent）。

职责：无损检测调度、PentestGPT 无害验证、MulVAL 定级、修复建议。SLA：高危 ≤1h。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.models.task import AgentTaskContract, TaskStep


class AssessorAgent(AgentBase):
    role = AgentRoleCode.ASSESSOR
    alias = "Vuln & Config Agent"
    responsibilities = (
        "三阶漏洞与配置风险评估调度（§5.4）",
        "无损优先检测（被动 CVE 匹配 + 指纹定向 nuclei 沙箱）",
        "只读无害二次验证（压低高危误报率 M5）",
        "MulVAL 上下文风险定级与修复建议派单",
    )
    default_tools = (
        "nuclei.sandbox",
        "wazuh.sca",
        "trivy.scan",
        "pentest.verify",
        "mulval.reason",
        "risk.preflight",
        "graphrag.query",
        "cypher.query",
    )
    sla = {"high_risk_hours": 1, "design_ref": "§6.1"}
    design_ref = "§5.4 / §6.1"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：无损检测 → 无害验证 → MulVAL 定级 → 建议与派单（§5.4 三阶）。"""

        if contract.steps:
            return list(contract.steps)
        return [
            TaskStep(tool="wazuh.sca", args={"baseline": ["cis", "djcp2", "campus_special"]}, risk_level="read"),
            TaskStep(tool="trivy.scan", args={"target": "sbom"}, risk_level="read"),
            TaskStep(tool="nuclei.sandbox", args={"template_source": "fingerprint-directed"}, risk_level="write"),
            TaskStep(tool="pentest.verify", args={"primitives": ["math_echo", "dnslog_oob", "static_resource_diff"]}, risk_level="write"),
            TaskStep(tool="mulval.reason", args={"source_zone": "internet"}, risk_level="read"),
            TaskStep(tool="graphrag.query", args={"query": "remediation guidance"}, risk_level="read"),
        ]

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["stages"] = ["passive_detect", "harmless_verify", "mulval_grade"]
        return base