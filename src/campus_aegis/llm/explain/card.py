"""四段式可解释预警卡片生成（设计方案 §5.7.2）。

四项可验证证据：
  ① 归因证据链（原始流量特征 / syscall PID / 异常频谱指标）
  ② 空间与责任定位（X 校区-X 实验楼-304 室-张某课题组-海康威视摄像头 级）
  ③ 攻击演进推演（MulVAL what-if：若不阻断，攻击者经哪条路径威胁核心服务器）
  ④ 分级处置建议与回滚方案（含快路径已执行动作与人工加固命令）
经 Guided Decoding 强制输出；置信度经 isotonic 温度校准；Citation Verification 拦截无出处断言。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.llm.rag.citation import CitationVerifier
from campus_aegis.models.report import (
    SECTION_TITLES,
    ExplainCard,
    ExplainSection,
    ExplainSectionKey,
    MachineReadableSextuple,
)

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

CARD_SCHEMA: dict[str, Any] = {
    "conclusion": {"type": "string"},
    "confidence": {"type": "number"},
    "attribution_evidence": {"type": "string"},
    "spatial_responsibility": {"type": "string"},
    "attack_progression": {"type": "string"},
    "response_and_rollback": {"type": "string"},
    "citations": {"type": "array"},
    "counter_evidence": {"type": "array"},
    "uncertainty": {"type": "string"},
}


class ExplainCardBuilder:
    """卡片构建器（人读四段式 + 机读六元组）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.citation = CitationVerifier()

    def build(
        self,
        *,
        incident_id: str | None = None,
        alert_ids: list[str] | None = None,
        root_id: str | None = None,
        sections: int = 4,
        citation_verify: bool = True,
        evidence: dict[str, Any] | None = None,
    ) -> ExplainCard:
        """生成卡片（框架阶段：结构化证据填充 + LLM 语言化占位）。"""

        evidence = evidence or {}
        card = ExplainCard(
            card_id=new_event_id("card"),
            incident_id=incident_id,
            alert_ids=alert_ids or [],
            title=f"安全事件可解释预警卡片 {incident_id or root_id or ''}".strip(),
        )
        retrieval = self._retrieve(root_id or incident_id, evidence)
        for key in list(ExplainSectionKey)[: max(0, min(4, sections))]:
            section = ExplainSection(key=key, title=SECTION_TITLES[key])
            section.content = self._render_section(key, evidence, retrieval)
            section.citations = retrieval.get("citations", [])[:8]
            card.sections[key] = section

        card.sextuple = self._sextuple(card, evidence)
        if citation_verify:
            report = self.citation.verify({"conclusion": card.sextuple.conclusion, "citations": card.sextuple.evidence_chain.retrieval_ids})
            card.citation_verified = bool(report["passed"])
            for section in card.sections.values():
                section.verified = card.citation_verified
        logger.info("卡片生成 %s incident=%s verified=%s", card.card_id, incident_id, card.citation_verified)
        return card

    # -- 内部 -------------------------------------------------------------------------
    def _retrieve(self, root_id: str | None, evidence: dict[str, Any]) -> dict[str, Any]:
        if self.container is None or root_id is None:
            return {"citations": list(evidence.get("citations", []))}
        try:
            return self.container.get("rag").retrieve(str(evidence.get("query", "事件调查与处置建议")), root_id=root_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("GraphRAG 检索失败，降级为纯证据填充: %s", exc)
            return {"citations": list(evidence.get("citations", []))}

    @staticmethod
    def _render_section(key: ExplainSectionKey, evidence: dict[str, Any], retrieval: dict[str, Any]) -> str:
        """按段落渲染（LLM 语言化在生产接入；此处输出结构化证据摘要，保证可验证）。"""

        if key == ExplainSectionKey.ATTRIBUTION_EVIDENCE:
            items = evidence.get("attribution", {})
            lines = [
                f"- 触发告警：{items.get('rule_id', 'n/a')}（{items.get('engine', 'n/a')}）",
                f"- 流量/频谱特征：{items.get('features', 'n/a')}",
                f"- 主机证据：PID={items.get('pid', 'n/a')} cmdline={items.get('cmdline', 'n/a')}",
                f"- 溯源异常边：{len(evidence.get('anomaly_edges', []))} 条",
            ]
        elif key == ExplainSectionKey.SPATIAL_RESPONSIBILITY:
            items = evidence.get("location", {})
            lines = [
                f"- 位置：{items.get('campus', '?')}-{items.get('building', '?')}-{items.get('room', '?')}",
                f"- 接入：{items.get('switch_port', 'n/a')}（配线架 {items.get('patch_panel', 'n/a')}）",
                f"- 责任人/课题组：{items.get('owner', '待确认')}（置信度 {items.get('owner_confidence', 'n/a')}）",
                f"- 设备：{items.get('vendor', '?')} {items.get('model', '?')}（{items.get('asset_type', '?')}）",
            ]
        elif key == ExplainSectionKey.ATTACK_PROGRESSION:
            items = evidence.get("what_if", {})
            lines = [
                f"- 当前战术阶段：{', '.join(evidence.get('tactics', [])) or 'n/a'}",
                f"- 可达路径（MulVAL）：{items.get('paths', 'n/a')}",
                f"- 若不阻断的影响：{items.get('impact', '待评估')}",
                f"- PathReachability：{items.get('path_reachability', 'n/a')}",
            ]
        else:
            items = evidence.get("response", {})
            lines = [
                f"- 快路径已执行：{', '.join(items.get('executed', [])) or '无'}",
                f"- 处置级别与审批：{items.get('level', 'n/a')} / {items.get('approval', 'n/a')}",
                f"- 人工加固命令：{'; '.join(items.get('hardening', [])) or 'n/a'}",
                f"- 回滚方案：{items.get('rollback', 'n/a')}",
            ]
        context_preview = str(retrieval.get("context", ""))[:300]
        if context_preview:
            lines.append(f"- 知识引用：{context_preview}")
        return "\n".join(lines)

    def _sextuple(self, card: ExplainCard, evidence: dict[str, Any]) -> MachineReadableSextuple:
        from campus_aegis.llm.explain.six_tuple import SixTupleBuilder

        return SixTupleBuilder(self.container).build(card, evidence)