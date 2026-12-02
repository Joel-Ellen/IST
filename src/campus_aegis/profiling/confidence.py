"""推理置信度管理（设计方案 §5.3：<0.9 者工作台提示确认，确认结果回写为监督样本）。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow

logger = get_logger(__name__)

CONFIRM_THRESHOLD = 0.9


class ReviewDecision(str, Enum):
    CONFIRMED = "confirmed"
    CORRECTED = "corrected"
    REJECTED = "rejected"
    PENDING = "pending"


@dataclass(slots=True)
class ReviewItem:
    """待确认推理结论（进入人工工作台）。"""

    item_id: str
    device_uuid: str
    field: str  # owner / location / asset_type
    predicted: Any
    confidence: float
    candidates: list[Any] = field(default_factory=list)
    decision: ReviewDecision = ReviewDecision.PENDING
    corrected_value: Any = None
    reviewer: str | None = None
    reviewed_at: datetime | None = None
    evidence_ids: list[str] = field(default_factory=list)


class ConfidenceManager:
    """置信度门控与监督样本回流（M1/M2/M6 持续达标机制）。"""

    def __init__(self, *, threshold: float = CONFIRM_THRESHOLD) -> None:
        self.threshold = threshold
        self._queue: dict[str, ReviewItem] = {}
        self.training_samples: list[dict[str, Any]] = []

    def submit(self, item: ReviewItem) -> ReviewItem:
        """提交推理结论；低于阈值者入人工确认队列。"""

        if item.confidence < self.threshold:
            self._queue[item.item_id] = item
            logger.info("推理结论待人工确认: %s (%s=%.3f < %.2f)", item.item_id, item.field, item.confidence, self.threshold)
        else:
            item.decision = ReviewDecision.CONFIRMED
            self._append_sample(item)
        return item

    def review(self, item_id: str, decision: ReviewDecision, *, reviewer: str, corrected_value: Any = None) -> ReviewItem:
        item = self._queue.get(item_id)
        if item is None:
            raise KeyError(f"待确认项不存在: {item_id}")
        item.decision = decision
        item.corrected_value = corrected_value
        item.reviewer = reviewer
        item.reviewed_at = utcnow()
        if decision in {ReviewDecision.CONFIRMED, ReviewDecision.CORRECTED}:
            self._append_sample(item)
        self._queue.pop(item_id, None)
        return item

    def _append_sample(self, item: ReviewItem) -> None:
        """确认/修正结果回流为监督样本（增量训练输入）。"""

        self.training_samples.append(
            {
                "device_uuid": item.device_uuid,
                "field": item.field,
                "label": item.corrected_value if item.decision == ReviewDecision.CORRECTED else item.predicted,
                "confidence": item.confidence,
                "decision": item.decision.value,
                "reviewer": item.reviewer,
                "ts": (item.reviewed_at or utcnow()).isoformat(),
            }
        )

    def pending(self) -> list[ReviewItem]:
        return list(self._queue.values())

    def stats(self) -> dict[str, Any]:
        return {
            "pending": len(self._queue),
            "training_samples": len(self.training_samples),
            "threshold": self.threshold,
        }