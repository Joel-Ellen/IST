"""模型基类与通用 Mixin。

统一约定（附录 A）：所有图谱边与推理结论均带 `valid_from / valid_to / confidence / evidence_ids`。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from campus_aegis.core.timeutils import to_iso, utcnow
from campus_aegis.core.types import Confidence, EvidenceId


class AegisModel(BaseModel):
    """平台模型基类：禁止未声明字段、支持枚举值序列化。"""

    model_config = ConfigDict(extra="forbid", use_enum_values=False, populate_by_name=True)

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)


class TemporalMixin(AegisModel):
    """时序有效性（图谱时序边 / 台账历史轨迹，§5.2.2）。"""

    valid_from: datetime = Field(default_factory=utcnow)
    valid_to: datetime | None = None  # None 表示当前有效

    def is_active_at(self, moment: datetime) -> bool:
        return self.valid_from <= moment and (self.valid_to is None or moment < self.valid_to)


class EvidenceMixin(AegisModel):
    """置信度与证据链（§5.7.2 六元组 / 附录 A 边属性）。"""

    confidence: Confidence = 1.0
    evidence_ids: list[EvidenceId] = Field(default_factory=list)
    method: str | None = None  # 产生该结论的方法/模型/规则 ID，用于可解释
    reviewed_by_human: bool = False

    def add_evidence(self, evidence_id: EvidenceId) -> None:
        if evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)


class TimestampMixin(AegisModel):
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)

    def touch(self) -> None:
        self.updated_at = utcnow()

    def created_at_iso(self) -> str | None:
        return to_iso(self.created_at)