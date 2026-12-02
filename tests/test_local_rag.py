"""本地 RAG：特征哈希向量 + BM25 融合 + 图社区摘要（§5.7.1；BGE-M3/Milvus 未接入）。"""

from __future__ import annotations

from campus_aegis.llm.rag.global_vector import GlobalVectorRetriever, cosine, hash_embedding
from campus_aegis.llm.rag.knowledge_base import KnowledgeBase
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType


def seeded_kb() -> KnowledgeBase:
    kb = KnowledgeBase()
    kb.add_text("sop-firewall", "防火墙策略变更需经过网管中心审批，教学核心资产只阻断攻击源会话。",
                category="emergency_sop", title="应急 SOP")
    kb.add_text("attck-t1071", "T1071 应用层协议命令与控制，缓解措施包括网络流量过滤与代理限制。",
                category="structured_kb", title="ATT&CK")
    kb.add_text("manual-camera", "摄像头固件升级步骤：先备份配置，再通过管理平台批量下发。",
                category="device_manual", title="设备手册")
    return kb


def test_hash_embedding_and_cosine():
    a = hash_embedding("防火墙 审批")
    b = hash_embedding("防火墙 审批")
    c = hash_embedding("摄像头 固件")
    assert a == b
    assert abs(sum(value * value for value in a) - 1.0) < 1e-9
    assert cosine(a, b) > cosine(a, c)


def test_bm25_and_vector_retrieval_find_relevant_documents():
    retriever = GlobalVectorRetriever(knowledge_base=seeded_kb())
    bm25 = retriever.bm25_search("防火墙 审批")
    assert bm25 and bm25[0]["doc_id"] == "sop-firewall"
    vector = retriever.vector_search("命令与控制 缓解")
    assert vector and vector[0]["doc_id"] == "attck-t1071"


def test_retrieve_fuses_bm25_and_vector():
    result = GlobalVectorRetriever(knowledge_base=seeded_kb()).retrieve("教学核心资产 阻断")
    assert result["embedding_backend"] == "hash_baseline"
    assert result["fused_hits"] and result["fused_hits"][0]["doc_id"] == "sop-firewall"
    assert result["bm25_hits"] and result["vector_hits"]
    assert result["kb_stats"]["chunks"] == 3


def test_community_summary_on_seeded_graph(container):
    store = container.get("graph_store")
    for index in range(12):
        store.upsert_node(GraphNode(node_id=f"cam-{index}", label=NodeLabel.ASSET,
                                    props={"device_uuid": f"cam-{index}", "building": "图书馆"}))
        store.upsert_node(GraphNode(node_id=f"port-{index}", label=NodeLabel.SWITCH_PORT,
                                    props={"switch": f"SW-{index % 3}", "port": index}))
        store.upsert_edge(GraphEdge(edge_id=f"e-{index}", rel_type=RelationType.CONNECTS_VIA,
                                    src_label=NodeLabel.ASSET, src_id=f"cam-{index}",
                                    dst_label=NodeLabel.SWITCH_PORT, dst_id=f"port-{index}", confidence=0.9))
    retriever = GlobalVectorRetriever(container=container, knowledge_base=seeded_kb())
    communities = retriever.graph_communities()
    assert communities and sum(item["size"] for item in communities) >= 12
    top = communities[0]
    assert top["key_nodes"] and "CONNECTS_VIA" in top["relation_counts"]

    summary = retriever.community_summary("图书馆 SW-0")
    assert summary["communities"]
    assert summary["total_communities"] >= 1
    assert "结构化社区统计" in summary["note"]


def test_community_summary_without_graph_data_is_explicit(settings):
    from campus_aegis.platform.container import build_container

    empty = build_container(settings.model_copy(deep=True))
    retriever = GlobalVectorRetriever(container=empty, knowledge_base=seeded_kb())
    summary = retriever.community_summary("任意")
    assert summary["communities"] == [] and "无数据" in summary["note"]


def test_knowledge_base_community_index_and_chunks():
    kb = seeded_kb()
    assert len(kb.chunks()) == 3
    index = kb.build_community_index()
    assert index["chunks"] == 3 and index["categories"]["emergency_sop"] == 1

def test_remote_embedding_preserves_order_and_rejects_invalid_dimensions(monkeypatch):
    from types import SimpleNamespace

    import pytest

    from campus_aegis.core.config import load_settings
    from campus_aegis.core.errors import ConfigurationError

    settings = load_settings(use_env=False)
    settings.vector.embedding_endpoint = "http://127.0.0.1:8000/v1"
    settings.vector.embedding_model = "BAAI/bge-m3"
    settings.vector.embedding_dim = 2
    retriever = GlobalVectorRetriever(SimpleNamespace(settings=settings))
    rows = [{"index": 1, "embedding": [0, 1]}, {"index": 0, "embedding": [1, 0]}]

    def service(url, **kwargs):
        assert url.endswith("/v1/embeddings")
        assert kwargs["json"]["model"] == "BAAI/bge-m3"
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"data": rows})

    monkeypatch.setattr("campus_aegis.llm.rag.global_vector.httpx.post", service)
    assert retriever._embed(["first", "second"]) == [[1, 0], [0, 1]]
    rows[0]["embedding"] = [0]
    with pytest.raises(ConfigurationError, match="invalid vectors"):
        retriever._embed(["first", "second"])
