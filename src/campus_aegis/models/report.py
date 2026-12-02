"""可解释预警与报告模型（设计方案 §5.7.2 四段式卡片 + 机器可读六元组 / §5.9 报告引擎 M18）。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import Field

from campus_aegis.core.constants import ActionLevel
from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import Confidence
from campus_aegis.models.base import AegisModel


class ExplainSectionKey(str, Enum):
    """四段式可解释预警卡片（§5.7.2）。"""

    ATTRIBUTION_EVIDENCE = "attribution_evidence"  # ① 归因证据链
    SPATIAL_RESPONSIBILITY = "spatial_responsibility"  # ② 空间与责任定位
    ATTACK_PROGRESSION = "attack_progression"  # ③ 攻击演进推演（MulVAL what-if）
    RESPONSE_AND_ROLLBACK = "response_and_rollback"  # ④ 分级处置建议与回滚方案


SECTION_TITLES: dict[ExplainSectionKey, str] = {
    ExplainSectionKey.ATTRIBUTION_EVIDENCE: "归因证据链",
    ExplainSectionKey.SPATIAL_RESPONSIBILITY: "空间与责任定位",
    ExplainSectionKey.ATTACK_PROGRESSION: "攻击演进推演",
    ExplainSectionKey.RESPONSE_AND_ROLLBACK: "分级处置建议与回滚方案",
}


class ExplainSection(AegisModel):
    key: ExplainSectionKey
    title: str
    content: str = ""
    citations: list[str] = Field(default_factory=list)  # 强制回带原文片段 ID（§5.7.1）
    verified: bool = False  # Citation Verification 结果（§5.7.2）


class EvidenceChain(AegisModel):
    """证据链四要素（§5.7.2 六元组之一）。"""

    subgraph_ids: list[str] = Field(default_factory=list)
    log_ids: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    retrieval_ids: list[str] = Field(default_factory=list)

    def is_empty(self) -> bool:
        return not (self.subgraph_ids or self.log_ids or self.rule_ids or self.retrieval_ids)


class SuggestedAction(AegisModel):
    action: str
    approval_level: ActionLevel = ActionLevel.L0_OBSERVE
    tool: str | None = None
    rollback: str | None = None
    already_executed_by_fastpath: bool = False
    manual_hardening_commands: list[str] = Field(default_factory=list)


class MachineReadableSextuple(AegisModel):
    """机器可读六元组：{结论, 置信度, 证据链, 影响面, 建议动作(含审批级), 反例与不确定性}。"""

    conclusion: str
    confidence: Confidence = 0.0
    calibrated_confidence: Confidence | None = None  # isotonic 温度校准后（§5.7.2）
    evidence_chain: EvidenceChain = Field(default_factory=EvidenceChain)
    impact: dict[str, Any] = Field(default_factory=dict)
    suggested_actions: list[SuggestedAction] = Field(default_factory=list)
    counter_evidence: list[str] = Field(default_factory=list)
    uncertainty: str | None = None


class ExplainCard(AegisModel):
    """四段式可解释预警卡片（人读）+ 六元组（机读）。"""

    card_id: str
    incident_id: str | None = None
    alert_ids: list[str] = Field(default_factory=list)
    title: str
    sections: dict[ExplainSectionKey, ExplainSection] = Field(default_factory=dict)
    sextuple: MachineReadableSextuple | None = None
    model_name: str | None = None
    generated_at: datetime = Field(default_factory=utcnow)
    citation_verified: bool = False
    pushed_to: list[str] = Field(default_factory=list)  # soc_dashboard / workbench

    def section(self, key: ExplainSectionKey) -> ExplainSection:
        if key not in self.sections:
            self.sections[key] = ExplainSection(key=key, title=SECTION_TITLES[key])
        return self.sections[key]

    def all_sections_present(self) -> bool:
        return all(k in self.sections and self.sections[k].content for k in ExplainSectionKey)


class ReportType(str, Enum):
    ASSET_LEDGER = "asset_ledger"
    RISK_ASSESSMENT = "risk_assessment"
    INCIDENT_INVESTIGATION = "incident_investigation"
    METRIC_ACCEPTANCE = "metric_acceptance"  # 月度验收报告（Auditor 自动生成，M18）
    COMPLIANCE_AUDIT = "compliance_audit"
    DAILY_BRIEF = "daily_brief"


class ReportRequest(AegisModel):
    report_id: str
    report_type: ReportType
    template: str
    scope: dict[str, Any] = Field(default_factory=dict)
    renderer: Literal["markdown", "chromium", "auto"] = "auto"
    lang: str = "zh-CN"
    callback_url: str | None = None
    async_mode: bool = True
    requested_by: str = "api"
    trace_id: str | None = None


class ReportResult(AegisModel):
    report_id: str
    status: Literal["pending", "rendering", "succeeded", "degraded", "failed", "manual_fallback"] = "pending"
    renderer_used: str | None = None
    output_uri: str | None = None
    attempts: int = 0
    degraded: bool = False  # 高负载降级为结构化统计模板（§5.9）
    graphrag_paragraphs: int = 0
    duration_ms: float | None = None
    error: str | None = None
    created_at: datetime = Field(default_factory=utcnow)