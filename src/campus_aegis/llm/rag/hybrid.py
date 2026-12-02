"""Hybrid Cyber-GraphRAG 双通道检索编排（设计方案 §5.7.1）。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.llm.rag.citation import CitationVerifier
from campus_aegis.llm.rag.global_vector import GlobalVectorRetriever
from campus_aegis.llm.rag.knowledge_base import KnowledgeBase
from campus_aegis.llm.rag.local_graph import LocalGraphRetriever
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class RetrievalResult(AegisModel):
    """双通道检索结果（引用强制回带片段 ID）。"""

    query: str
    root_id: str | None = None
    local: dict[str, Any] = Field(default_factory=dict)
    global_: dict[str, Any] = Field(default_factory=dict, alias="global")
    citations: list[str] = Field(default_factory=list)
    context: str = ""
    external_content: bool = False
    latency_ms: float | None = None


class HybridCyberGraphRAG:
    """双通道知识中枢：局部子图 + 全局向量/社区摘要。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.kb = KnowledgeBase(categories=settings.rag.knowledge_base_categories if settings else ())
        if settings and settings.vector.corpus_path is not None:
            self.kb.load_jsonl(settings.vector.corpus_path)
        self.local = LocalGraphRetriever(container.get("graph_store") if container is not None else None, hops=settings.rag.local_hops if settings else 2)
        self.global_ = GlobalVectorRetriever(container, self.kb)
        self.citation = CitationVerifier()
        self.top_k = settings.rag.global_top_k if settings else 8

    def retrieve(self, query: str, *, root_id: str | None = None, top_k: int | None = None) -> dict[str, Any]:
        """执行双通道检索并组装上下文（外部内容标记 untrusted）。"""

        import time

        started = time.perf_counter()
        limit = top_k or self.top_k
        local_ctx = self.local.retrieve(root_id) if root_id else {"status": "no_root"}
        global_ctx = self.global_.retrieve(query, top_k=limit)
        citations = [h["chunk_id"] for h in global_ctx.get("bm25_hits", [])]
        self.citation.register(citations)
        context = self._compose(local_ctx, global_ctx)
        result = RetrievalResult(
            query=query,
            root_id=root_id,
            local=local_ctx,
            global_=global_ctx,
            citations=citations,
            context=context,
            external_content=bool(citations),
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
        )
        return result.model_dump(mode="json", by_alias=True)

    @staticmethod
    def _compose(local_ctx: dict[str, Any], global_ctx: dict[str, Any]) -> str:
        parts: list[str] = []
        if local_ctx.get("context"):
            parts.append("## 局部子图上下文\n" + str(local_ctx["context"])[:2000])
        hits = global_ctx.get("bm25_hits", [])
        if hits:
            parts.append("## 全局知识片段\n" + "\n".join(f"- [{h['chunk_id']}] {h['text'][:200]}" for h in hits[:5]))
        if not parts:
            parts.append("## 上下文\n（知识库为空，框架阶段请先灌入 §5.7.1 的 8 类知识）")
        return "\n\n".join(parts)

    def kb_stats(self) -> dict[str, Any]:
        return self.kb.stats()
