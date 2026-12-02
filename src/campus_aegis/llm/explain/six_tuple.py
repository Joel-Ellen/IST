"""机器可读六元组（设计方案 §5.7.2）。

{结论, 置信度, 证据链[子图ID+日志ID+规则ID+检索片段ID], 影响面, 建议动作(含审批级), 反例与不确定性}
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.constants import ActionLevel
from campus_aegis.models.report import EvidenceChain, ExplainCard, MachineReadableSextuple, SuggestedAction

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer


class SixTupleBuilder:
    """六元组构建器。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def build(self, card: ExplainCard, evidence: dict[str, Any]) -> MachineReadableSextuple:
        chain = EvidenceChain(
            subgraph_ids=list(evidence.get("subgraph_ids", [])),
            log_ids=list(evidence.get("log_ids", [])) or list(card.alert_ids),
            rule_ids=list(evidence.get("rule_ids", [])),
            retrieval_ids=list(evidence.get("citations", [])),
        )
        actions = [
            SuggestedAction(
                action=item.get("action", ""),
                approval_level=ActionLevel(item.get("level", "L0")),
                tool=item.get("tool"),
                rollback=item.get("rollback"),
                already_executed_by_fastpath=bool(item.get("executed", False)),
                manual_hardening_commands=list(item.get("hardening", [])),
            )
            for item in evidence.get("suggested_actions", [])
        ]
        raw_confidence = float(evidence.get("confidence", 0.0) or 0.0)
        calibrated = self._calibrate(raw_confidence)
        return MachineReadableSextuple(
            conclusion=str(evidence.get("conclusion") or card.title),
            confidence=raw_confidence,
            calibrated_confidence=calibrated,
            evidence_chain=chain,
            impact=dict(evidence.get("impact", {})),
            suggested_actions=actions,
            counter_evidence=list(evidence.get("counter_evidence", [])),
            uncertainty=evidence.get("uncertainty"),
        )

    def _calibrate(self, confidence: float) -> float | None:
        """置信度经历史确认率 isotonic 温度校准（§5.7.2）。"""

        if self.container is None:
            return None
        try:
            from campus_aegis.llm.explain.calibration import ConfidenceCalibrator

            calibrator: ConfidenceCalibrator = self.container.get("explain_builder").calibrator  # type: ignore[attr-defined]
            return calibrator.calibrate_one(confidence)
        except Exception:  # noqa: BLE001 - 未训练时退回原始置信度
            return confidence