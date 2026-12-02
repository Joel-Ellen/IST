"""Exercise project retrieval against an isolated collection on the local Milvus."""
import json
import uuid
from types import SimpleNamespace

from campus_aegis.core.config import load_settings
from campus_aegis.llm.rag.global_vector import GlobalVectorRetriever
from campus_aegis.llm.rag.knowledge_base import KnowledgeBase

settings = load_settings(use_env=False)
settings.vector.backend = "milvus"
settings.vector.milvus_uri = "http://127.0.0.1:19530"
settings.vector.collection = "ist_rag_smoke_" + uuid.uuid4().hex[:12]
kb = KnowledgeBase()
kb.add_text("firewall", "防火墙策略变更需经过审批。", category="sop", title="审批流程")
kb.add_text("camera", "摄像头固件升级需备份。", category="manual", title="摄像头手册")
retriever = GlobalVectorRetriever(SimpleNamespace(settings=settings), kb)
retriever._milvus_request("collections/create", {"dimension": settings.vector.embedding_dim, "metricType": "COSINE"})
try:
    assert retriever.index_milvus() == 2
    result = retriever.retrieve("防火墙审批", include_communities=False)
    assert result["vector_backend"] == "milvus" and result["vector_hits"][0]["doc_id"] == "firewall", result
    assert not retriever.vector_search("防火墙审批", category="missing")
    print(json.dumps({"vector_backend":"milvus", "embedding_backend":result["embedding_backend"],
                      "indexed_chunks": 2, "top_document": "firewall"}))
finally:
    retriever._milvus_request("collections/drop", {})
