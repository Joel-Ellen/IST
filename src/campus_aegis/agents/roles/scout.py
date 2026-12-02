"""Scout 测绘智能体（设计方案 §6.1；方案 B 别名：Asset & Profiling Agent）。

职责：扫描计划与执行、四模态识别、台账维护、影子发现。
SLA：全量巡检 ≤24h；新接入毫秒级增量识别。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.base import AgentBase, AgentContext
from campus_aegis.core.constants import AgentRoleCode
from campus_aegis.core.logging import get_logger
from campus_aegis.models.task import AgentTaskContract, TaskStep

logger = get_logger(__name__)


class ScoutAgent(AgentBase):
    role = AgentRoleCode.SCOUT
    alias = "Asset & Profiling Agent"
    responsibilities = (
        "扫描计划与执行（校园友好分档）",
        "四模态指纹识别与融合",
        "资产台账维护（Device_UUID 锚定入图）",
        "未知/影子资产差分发现与低扰复核",
    )
    default_tools = (
        "passive_features.pull",
        "active_probe.run",
        "fingerprint.fuse",
        "llm.zeroshot_classify",
        "graph.upsert_asset",
        "ledger.diff",
        "mapping.plan_shards",
        "mapping.run_census",
        "mapping.run_port_service",
        "mapping.run_fingerprint",
        "packetfence.snmp",
        "netbox.api",
        "risk.preflight",
    )
    sla = {"full_patrol_hours": 24, "incremental_identify": "ms_level", "design_ref": "§6.1"}
    design_ref = "§5.1 / §5.2 / §6.1"

    def plan(self, contract: AgentTaskContract, context: AgentContext) -> list[TaskStep]:
        """SOP：被动优先 → 低扰主动 → 融合识别 → 入图 → 预检（§4.3 闭环一）。"""

        steps = list(contract.steps)
        if steps:
            return steps
        profile = contract.constraints.resolved_scan_profile.value
        return [
            TaskStep(tool="passive_features.pull", args={"modalities": ["xstat", "xfreq", "gcorr"]}, risk_level="read"),
            TaskStep(tool="mapping.plan_shards", args={"profile": profile, "kind": "event_triggered"}, risk_level="read"),
            TaskStep(tool="active_probe.run", args={"profile": profile}, risk_level="write"),
            TaskStep(tool="fingerprint.fuse", args={"model": "gated_multimodal_v2", "tau": 0.85}, risk_level="read"),
            TaskStep(tool="graph.upsert_asset", args={"anchor": "device_uuid", "state": "candidate"}, risk_level="write"),
            TaskStep(tool="risk.preflight", args={"checks": ["default_cred", "exposure", "rogue_nat"]}, risk_level="read"),
        ]

    def reflect(self, contract: AgentTaskContract, results: Any, context: AgentContext) -> dict[str, Any]:
        base = super().reflect(contract, results, context)
        base["sop"] = "passive_first_then_low_impact_active"
        base["scan_profile"] = contract.constraints.scan_profile
        return base