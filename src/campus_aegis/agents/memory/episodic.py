"""情景记忆（历史事件与处置效果，设计方案 §6.3）。

生产：向量库（Milvus + BGE-M3）相似度检索；框架阶段：关键词/TF 打分 + 向量检索占位。
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from pydantic import Field

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)


class EpisodeRecord(AegisModel):
    """一条情景记忆（事件 + 处置 + 效果）。"""

    episode_id: str
    kind: str = "incident"  # incident / response / patrol / verification
    summary: str = ""
    tags: list[str] = Field(default_factory=list)
    asset_ids: list[str] = Field(default_factory=list)
    incident_id: str | None = None
    playbook: str | None = None
    outcome: str | None = None  # succeeded / rolled_back / escalated
    effectiveness: float | None = None  # 处置效果评分（回流为监督样本）
    evidence_ids: list[str] = Field(default_factory=list)
    embedding_ref: str | None = None
    ts: datetime = Field(default_factory=utcnow)


class EpisodicMemory:
    """情景记忆库。"""

    def __init__(self, *, max_records: int = 20000) -> None:
        self.max_records = max_records
        self._records: list[EpisodeRecord] = []

    def remember(self, record: EpisodeRecord) -> EpisodeRecord:
        self._records.append(record)
        if len(self._records) > self.max_records:
            del self._records[: len(self._records) - self.max_records]
        return record

    def search(self, query: str, *, top_k: int = 5, kind: str | None = None) -> list[dict[str, Any]]:
        """关键词打分检索（生产替换为向量检索）。"""

        tokens = [t for t in _tokenize(query) if len(t) > 1]
        if not tokens:
            pool = self._records[-top_k:]
            return [r.to_json_dict() for r in reversed(pool)]
        scored: list[tuple[float, EpisodeRecord]] = []
        query_counts = Counter(tokens)
        for record in self._records:
            if kind and record.kind != kind:
                continue
            haystack = Counter(_tokenize(f"{record.summary} {' '.join(record.tags)} {' '.join(record.asset_ids)} {record.playbook or ''}"))
            overlap = sum(min(query_counts[t], haystack.get(t, 0)) for t in query_counts)
            if overlap:
                scored.append((overlap / (sum(query_counts.values()) or 1), record))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [{"score": round(s, 4), **r.to_json_dict()} for s, r in scored[:top_k]]

    def vector_search(self, embedding: list[float], *, top_k: int = 5) -> list[dict[str, Any]]:
        """向量检索（占位）。

        TODO(§6.3 / §5.7.1): Milvus + BGE-M3 向量检索，情景记忆与语义记忆共享索引服务。
        """

        raise NotImplementedCapabilityError("EpisodicMemory.vector_search", "§6.3 三级记忆")

    def recent(self, limit: int = 20) -> list[EpisodeRecord]:
        return self._records[-limit:]

    def stats(self) -> dict[str, Any]:
        kinds = Counter(r.kind for r in self._records)
        return {"records": len(self._records), "by_kind": dict(kinds), "max_records": self.max_records}


def _tokenize(text: str) -> list[str]:
    import re

    return [t.lower() for t in re.split(r"[^0-9A-Za-z_\u4e00-\u9fff]+", text or "") if t]