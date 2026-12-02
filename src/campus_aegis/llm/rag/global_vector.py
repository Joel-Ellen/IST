"""全局知识通道（设计方案 §5.7.1 Global Vector & Community Retrieval）。

已实现：BM25 关键词检索 + **本地向量检索**（确定性特征哈希嵌入，作为 BGE-M3 的工程
基线；Milvus/BGE-M3 为可替换后端）+ **真实图社区摘要**（网络图社区检测 + 结构化统计）。
检索 ATT&CK 缓解措施、补丁指南、《高校网络安全事件应急预案》条款。
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import TYPE_CHECKING, Any

import httpx

from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.logging import get_logger
from campus_aegis.llm.rag.knowledge_base import KnowledgeBase

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

_TOKEN = re.compile(r"[A-Za-z0-9_]+|[一-鿿]")


def hash_embedding(text: str, *, dim: int = 1024) -> list[float]:
    """确定性特征哈希嵌入（词袋 → 分桶 + L2 归一化）。

    这不是 BGE-M3 语义嵌入：它按词面重合度量相似度。作为无模型环境下的**可运行基线**，
    接入 BGE-M3/Milvus 后可替换 ``vector_search`` 的嵌入与索引，接口不变。
    """

    vector = [0.0] * dim
    tokens = _TOKEN.findall(text.lower())
    for token in tokens:
        bucket = int(hashlib.sha256(token.encode("utf-8")).hexdigest()[:8], 16) % dim
        vector[bucket] += 1.0
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def cosine(left: list[float], right: list[float]) -> float:
    return sum(a * b for a, b in zip(left, right, strict=False))


class GlobalVectorRetriever:
    """全局检索器（向量 + 社区摘要 + BM25）。"""

    def __init__(self, container: ServiceContainer | None = None, knowledge_base: KnowledgeBase | None = None) -> None:
        self.container = container
        self.kb = knowledge_base or KnowledgeBase()
        self.settings = container.settings if container is not None else None
        self._embeddings: dict[str, list[float]] = {}
        self._embedding_dim = int(self.settings.vector.embedding_dim) if self.settings is not None else 1024

    def _chunk_vector(self, chunk_id: str, text: str) -> list[float]:
        vector = self._embeddings.get(chunk_id)
        if vector is None:
            vector = hash_embedding(text, dim=self._embedding_dim)
            self._embeddings[chunk_id] = vector
        return vector

    def _embed(self, texts: list[str]) -> list[list[float]]:
        config = self.settings.vector if self.settings is not None else None
        if config is None or not config.embedding_endpoint:
            return [hash_embedding(text, dim=self._embedding_dim) for text in texts]
        headers = {}
        if config.embedding_api_key:
            headers["Authorization"] = "Bearer " + config.embedding_api_key.get_secret_value()
        try:
            response = httpx.post(
                config.embedding_endpoint.rstrip("/") + "/embeddings",
                json={"model": config.embedding_model, "input": texts},
                headers=headers, timeout=60, trust_env=False,
            )
            response.raise_for_status()
            rows = sorted(response.json()["data"], key=lambda row: row["index"])
            vectors = [row["embedding"] for row in rows]
            if [row["index"] for row in rows] != list(range(len(texts))) or any(
                not isinstance(vector, list) or len(vector) != self._embedding_dim
                or any(type(value) not in (float, int) or not math.isfinite(value) for value in vector)
                for vector in vectors
            ):
                raise ValueError("Unexpected embedding vectors")
        except (httpx.HTTPError, ValueError, KeyError, TypeError, OverflowError) as exc:
            raise ConfigurationError("Embedding service failed or returned invalid vectors") from exc
        return vectors

    def vector_search(self, query: str, *, top_k: int = 8, category: str | None = None) -> list[dict[str, Any]]:
        """本地向量检索（余弦相似度；特征哈希嵌入，见模块说明）。"""

        if self.settings is not None and self.settings.vector.backend == "milvus":
            return self._milvus_search(self._embed([query])[0], top_k, category)
        query_vector = hash_embedding(query, dim=self._embedding_dim)
        scored: list[tuple[float, Any]] = []
        for chunk in self.kb.chunks():
            if category and chunk.category != category:
                continue
            score = cosine(query_vector, self._chunk_vector(chunk.chunk_id, chunk.text))
            if score > 0:
                scored.append((score, chunk))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [
            {"chunk_id": chunk.chunk_id, "doc_id": chunk.doc_id, "category": chunk.category,
             "title": chunk.title, "score": round(score, 6), "text": chunk.text[:400]}
            for score, chunk in scored[:top_k]
        ]

    def _milvus_id(self, chunk) -> int:
        parts = [chunk.chunk_id, chunk.text]
        if self.settings.vector.embedding_endpoint:
            parts.extend([self.settings.vector.embedding_model, self._embedding_dim])
        material = json.dumps(parts, ensure_ascii=False).encode()
        return int.from_bytes(hashlib.sha256(material).digest()[:8], "big") >> 1

    def _milvus_request(self, action: str, payload: dict) -> dict:
        config = self.settings.vector
        try:
            response = httpx.post(config.milvus_uri.rstrip("/") + "/v2/vectordb/" + action,
                                  json={"collectionName": config.collection, **payload}, timeout=15, trust_env=False)
            response.raise_for_status()
            result = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ConfigurationError("Milvus vector request failed") from exc
        if not isinstance(result, dict) or result.get("code") != 0:
            raise ConfigurationError("Milvus rejected vector request; check collection and index")
        return result

    def index_milvus(self) -> int:
        """Upsert the current knowledge snapshot into a provisioned COSINE collection."""
        if self.settings is None or self.settings.vector.backend != "milvus":
            raise ConfigurationError("Milvus indexing requires vector.backend=milvus")
        chunks = list(self.kb.chunks())
        for start in range(0, len(chunks), 64):
            batch = chunks[start:start + 64]
            vectors = self._embed([chunk.text for chunk in batch])
            self._milvus_request("entities/upsert", {"data": [
                {"id": self._milvus_id(chunk), "vector": vector}
                for chunk, vector in zip(batch, vectors, strict=True)
            ]})
        return len(chunks)

    def _milvus_search(self, vector: list[float], top_k: int, category: str | None) -> list[dict]:
        chunks = {self._milvus_id(chunk): chunk for chunk in self.kb.chunks()
                  if not category or chunk.category == category}
        if not chunks or top_k <= 0:
            return []
        response = self._milvus_request("entities/search", {
            "data": [vector], "limit": min(top_k, len(chunks)), "consistencyLevel": "Strong",
            "filter": f"id in {list(chunks)}",
        })
        hits = []
        for item in response["data"]:
            chunk = chunks.get(int(item["id"]))
            score = float(item["distance"])
            if chunk is not None and score > 0:
                hits.append({"chunk_id": chunk.chunk_id, "doc_id": chunk.doc_id, "category": chunk.category,
                             "title": chunk.title, "score": round(score, 6), "text": chunk.text[:400]})
        return hits

    def bm25_search(self, query: str, *, top_k: int = 8, category: str | None = None) -> list[dict[str, Any]]:
        """BM25 检索（框架可运行）。"""

        hits = self.kb.keyword_search(query, top_k=top_k, category=category)
        return [
            {
                "chunk_id": chunk.chunk_id,
                "doc_id": chunk.doc_id,
                "category": chunk.category,
                "title": chunk.title,
                "score": score,
                "text": chunk.text[:400],
            }
            for score, chunk in hits
        ]

    def graph_communities(self, *, max_nodes: int = 20000) -> list[dict[str, Any]]:
        """从图存储构建网络图并做社区检测（Louvain；无图数据返回空列表）。

        返回每个社区的规模、标签分布与关键节点（按度数）；这是**结构化社区摘要**，
        不是 LLM 生成的社区报告（后者由 Auditor 智能体按需生成，§5.7.1）。
        """

        if self.container is None:
            return []
        try:
            store = self.container.get("graph_store")
        except Exception:  # noqa: BLE001 - 图存储不可用不影响检索
            return []
        import networkx as nx

        graph = nx.Graph()
        count = 0
        try:
            for batch in store.iter_edges(batch_size=500):
                for edge in batch:
                    graph.add_edge(edge.src_id, edge.dst_id, rel=edge.rel_type.value)
                    count += 1
                    if count >= max_nodes * 4:
                        break
                if count >= max_nodes * 4:
                    break
        except Exception as exc:  # noqa: BLE001
            logger.warning("社区摘要读取图失败: %s", exc)
            return []
        if graph.number_of_nodes() == 0:
            return []
        try:
            communities = nx.community.louvain_communities(graph, seed=42)
        except Exception:  # noqa: BLE001 - 老版本 networkx 回退贪心模块度
            communities = nx.community.greedy_modularity_communities(graph)
        results: list[dict[str, Any]] = []
        degrees = dict(graph.degree())
        for index, members in enumerate(sorted(communities, key=len, reverse=True)[:20]):
            top_nodes = sorted(members, key=lambda node: degrees.get(node, 0), reverse=True)[:5]
            relations = [
                graph[u][v]["rel"] for u, v in graph.subgraph(members).edges() if "rel" in graph[u][v]
            ]
            relation_counts: dict[str, int] = {}
            for rel in relations:
                relation_counts[rel] = relation_counts.get(rel, 0) + 1
            results.append({
                "community_id": f"c{index}",
                "size": len(members),
                "key_nodes": top_nodes,
                "relation_counts": dict(sorted(relation_counts.items(), key=lambda kv: -kv[1])[:5]),
            })
        return results

    def community_summary(self, query: str, *, top_k: int = 3) -> dict[str, Any]:
        """社区摘要（结构化统计 + 与查询词面相关性排序；LLM 摘要由审计智能体按需生成）。"""

        communities = self.graph_communities()
        if not communities:
            return {"query": query, "communities": [], "note": "图存储无数据或图后端不可用"}
        tokens = {token.lower() for token in _TOKEN.findall(query)}

        def relevance(item: dict[str, Any]) -> float:
            haystack = " ".join(item["key_nodes"]).lower() + " " + " ".join(item["relation_counts"]).lower()
            hits = sum(1 for token in tokens if token in haystack)
            return hits / (len(tokens) or 1)

        ranked = sorted(communities, key=relevance, reverse=True)[:top_k]
        return {
            "query": query,
            "communities": ranked,
            "total_communities": len(communities),
            "note": "结构化社区统计（Louvain）；LLM 社区报告未生成",
        }

    def retrieve(self, query: str, *, top_k: int = 8, include_communities: bool = True) -> dict[str, Any]:
        """融合检索：BM25 + 本地向量（RRF 融合）+ 社区摘要。"""

        bm25 = self.kb.keyword_search(query, top_k=top_k)
        vector = self.vector_search(query, top_k=top_k)
        fused: dict[str, float] = {}
        for rank, (_score, chunk) in enumerate(bm25, start=1):
            fused[chunk.chunk_id] = fused.get(chunk.chunk_id, 0.0) + 1.0 / (60 + rank)
        for rank, hit in enumerate(vector, start=1):
            fused[hit["chunk_id"]] = fused.get(hit["chunk_id"], 0.0) + 1.0 / (60 + rank)
        by_id = {chunk.chunk_id: chunk for chunk in self.kb.chunks()}
        fused_hits = [
            {"chunk_id": chunk_id, "doc_id": by_id[chunk_id].doc_id, "category": by_id[chunk_id].category,
             "title": by_id[chunk_id].title, "score": round(score, 6), "text": by_id[chunk_id].text[:400]}
            for chunk_id, score in sorted(fused.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
            if chunk_id in by_id
        ]
        return {
            "query": query,
            "bm25_hits": [
                {"chunk_id": c.chunk_id, "doc_id": c.doc_id, "category": c.category, "score": s, "text": c.text[:400]}
                for s, c in bm25
            ],
            "vector_hits": vector,
            "fused_hits": fused_hits,
            "community_summary": self.community_summary(query) if include_communities else None,
            "embedding_backend": self.settings.vector.embedding_model if (
                self.settings is not None and self.settings.vector.backend == "milvus"
                and self.settings.vector.embedding_endpoint
            ) else "hash_baseline",
            "vector_backend": self.settings.vector.backend if self.settings is not None else "memory",
            "kb_stats": self.kb.stats(),
        }
