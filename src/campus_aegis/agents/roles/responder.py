"""Responder 处置智能体（设计方案 §6.1；方案 B 别名：Zero-Trust SOAR Agent）。

职责：方案生成、playbook 执行、验证回滚、复盘。SLA：快路径 P50 1.85s。
唯一具备高危工具（隔离/冻结/断网）调用权限的角色，且受审批矩阵约束（§6.4）。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.models.task import AgentTaskContract, TaskStep


class ResponderAgent(AgentBase):
    role = AgentRoleCode.RESPONDER
    alias = "Zero-Trust SOAR Agent"
    responsibilities = (
        "处置方案生成与分级审批（L0–L3）",
        "快路径预编译原子剧本执行（三 PEP 并行，P50 1.85s）",
        "处置验证与失败自动回滚重试",
        "处置复盘与效果回流（情景记忆）",
    )
    default_tools = (
        "shuffle.run",
        "packetfence.coa",
        "cilium.ebpf_policy",
        "openziti.revoke_token",
        "wazuh.active_response",
        "keycloak.step_up_mfa",
        "keycloak.freeze_account",
        "casbin.decide",
        "trust.score",
        "net.check_reachability",
        "edr.check_policy",
    )
    sla = {"fastpath_p50_ms": 1850, "fastpath_p99_ms": 3770, "design_ref": "§5.8.2 / §6.1"}
    design_ref = "§5.8 / §6.1"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：信任评分 → PDP 决策 → 三 PEP 并行下发 → 验证 → 回滚或复盘（§5.8.2/§5.8.3）。"""

        if contract.steps:
            return list(contract.steps)
        return [
            TaskStep(tool="trust.score", args={"subject": contract.inputs.asset_hint.get("device_uuid")}, risk_level="read"),
            TaskStep(tool="casbin.decide", args={"action": "execute", "object": "/api/v1/playbooks/fastpath"}, risk_level="read"),
            TaskStep(tool="packetfence.coa", args={"action": "quarantine_vlan", "budget_ms": 800}, risk_level="high_risk"),
            TaskStep(tool="cilium.ebpf_policy", args={"deny": ["lateral_smb", "outbound_nonwhitelist"]}, risk_level="high_risk"),
            TaskStep(tool="openziti.revoke_token", args={"subject": "bound_sessions(asset)"}, risk_level="high_risk"),
            TaskStep(tool="net.check_reachability", args={"expect": "denied"}, risk_level="read"),
        ]

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["fastpath_budget_ms"] = self.sla["fastpath_p50_ms"]
        base["requires_dual_sign"] = True
        return base