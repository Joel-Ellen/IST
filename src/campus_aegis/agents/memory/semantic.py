"""语义记忆（资产图谱 + 知识库 GraphRAG 索引，设计方案 §6.3）。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.core.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class SemanticMemory:
    """语义记忆：以图谱与知识库为长期记忆载体（委托 graph_store 与 Hybrid Cyber-GraphRAG）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def graph_summary(self) -> dict[str, Any]:
        if self.container is None:
            return {}
        return self.container.get("graph_store").snapshot()

    def recall(self, query: str, *, root_id: str | None = None, top_k: int = 8) -> dict[str, Any]:
        """双通道检索（局部子图 + 全局向量/社区摘要，§5.7.1）。"""

        if self.container is None:
            return {"query": query, "status": "no_container"}
        return self.container.get("rag").retrieve(query, root_id=root_id, top_k=top_k)

    def knowledge_categories(self) -> list[str]:
        if self.container is None:
            return []
        return list(self.container.settings.rag.knowledge_base_categories)