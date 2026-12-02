"""知识库（设计方案 §5.7.1：8 类知识；文档解析由 RAGFlow 承担，表格/流程图）。"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from campus_aegis.core.errors import ConfigurationError, NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)

KNOWLEDGE_CATEGORIES: tuple[str, ...] = (
    "regulation",  # 法规制度
    "emergency_sop",  # 应急预案 SOP
    "device_manual",  # 设备手册/厂商公告
    "ticket_history",  # 历史工单复盘
    "structured_kb",  # CVE/CWE/ATT&CK/D3FEND
    "asset_graph",  # 校园资产图谱
    "report_template",  # 报告模板
    "academic_calendar",  # 教学科研日历
)


class DocumentChunk(AegisModel):
    """文档切片（引用强制回带原文片段 ID，§5.7.1）。"""

    chunk_id: str
    doc_id: str
    category: str = "regulation"
    title: str = ""
    text: str = ""
    page: int | None = None
    table_ref: str | None = None
    embedding_ref: str | None = None
    source_uri: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    meta: dict[str, Any] = Field(default_factory=dict)


class KnowledgeBase:
    """知识库（框架阶段：内存切片 + BM25 式关键词检索；生产接 RAGFlow + Milvus）。"""

    def __init__(self, *, categories: Iterable[str] = KNOWLEDGE_CATEGORIES) -> None:
        self.categories = list(categories)
        self._chunks: dict[str, DocumentChunk] = {}

    def add(self, chunk: DocumentChunk) -> DocumentChunk:
        if not chunk.chunk_id:
            chunk.chunk_id = hashlib.sha256(f"{chunk.doc_id}|{chunk.text[:200]}".encode()).hexdigest()[:16]
        self._chunks[chunk.chunk_id] = chunk
        return chunk

    def load_jsonl(self, path: Path) -> int:
        """Load validated, pre-chunked documents from the configured snapshot."""
        loaded: dict[str, DocumentChunk] = {}
        try:
            with path.open(encoding="utf-8-sig") as stream:
                for number, line in enumerate(stream, 1):
                    if not line.strip():
                        continue
                    try:
                        chunk = DocumentChunk.model_validate_json(line)
                    except ValueError as exc:
                        raise ConfigurationError(f"Invalid knowledge chunk on line {number}") from exc
                    if not chunk.chunk_id.strip() or not chunk.doc_id.strip() or not chunk.text.strip() or chunk.chunk_id in loaded:
                        raise ConfigurationError(f"Empty or duplicate knowledge chunk on line {number}")
                    loaded[chunk.chunk_id] = chunk
        except (OSError, UnicodeError) as exc:
            raise ConfigurationError("Unable to read the configured knowledge corpus") from exc
        if not loaded:
            raise ConfigurationError("Configured knowledge corpus is empty")
        self._chunks.update(loaded)
        return len(loaded)

    def add_text(self, doc_id: str, text: str, *, category: str = "regulation", title: str = "", chunk_size: int = 800) -> list[DocumentChunk]:
        """简单定长切片（生产由 RAGFlow 承担版面/表格解析）。"""

        created: list[DocumentChunk] = []
        for index in range(0, len(text), chunk_size):
            piece = text[index : index + chunk_size]
            chunk = DocumentChunk(
                chunk_id=f"{doc_id}#{index // chunk_size}",
                doc_id=doc_id,
                category=category,
                title=title,
                text=piece,
            )
            created.append(self.add(chunk))
        return created

    def keyword_search(self, query: str, *, top_k: int = 8, category: str | None = None) -> list[tuple[float, DocumentChunk]]:
        """BM25 式关键词打分（框架实现：词频/逆文档频率近似）。"""

        import math
        import re

        tokens = [t.lower() for t in re.split(r"[^0-9A-Za-z_\u4e00-\u9fff]+", query) if len(t) > 1]
        if not tokens:
            return []
        pool = [c for c in self._chunks.values() if category is None or c.category == category]
        if not pool:
            return []
        df: dict[str, int] = {}
        for token in tokens:
            df[token] = sum(1 for c in pool if token in c.text.lower() or token in c.title.lower())
        scored: list[tuple[float, DocumentChunk]] = []
        for chunk in pool:
            haystack = f"{chunk.title} {chunk.text}".lower()
            score = 0.0
            for token in tokens:
                tf = haystack.count(token)
                if tf == 0:
                    continue
                idf = math.log((len(pool) + 1) / (df.get(token, 0) + 1)) + 1.0
                score += idf * (tf / (tf + 10))
            if score > 0:
                scored.append((round(score, 4), chunk))
        scored.sort(key=lambda item: item[0], reverse=True)
        return scored[:top_k]

    def parse_document(self, path: str) -> list[DocumentChunk]:
        """RAGFlow 文档解析（占位）。

        TODO(§5.7.1): 接 RAGFlow 处理表格/流程图，输出带片段 ID 的切片。
        """

        raise NotImplementedCapabilityError("KnowledgeBase.parse_document", "§5.7.1 RAGFlow 文档解析")

    def build_community_index(self) -> dict[str, Any]:
        """GraphRAG 社区索引：返回按类别的切片统计（真实图社区见 GlobalVectorRetriever）。"""

        return {"categories": self.stats()["by_category"], "chunks": len(self._chunks),
                "note": "图社区摘要由 GlobalVectorRetriever.graph_communities 基于图存储计算"}

    def chunks(self) -> list[DocumentChunk]:
        """全部切片（插入顺序；检索器遍历使用）。"""

        return list(self._chunks.values())

    def stats(self) -> dict[str, Any]:
        by_category: dict[str, int] = {}
        for chunk in self._chunks.values():
            by_category[chunk.category] = by_category.get(chunk.category, 0) + 1
        return {"chunks": len(self._chunks), "by_category": by_category, "categories": self.categories}
