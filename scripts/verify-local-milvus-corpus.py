"""Verify snapshot import via the CLI and retrieval via the application RAG path."""
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from campus_aegis.core.config import load_settings
from campus_aegis.llm.rag.hybrid import HybridCyberGraphRAG
from campus_aegis.platform.container import build_container

with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "corpus.jsonl"
    chunks = [
        {"chunk_id": "a", "doc_id": "firewall", "text": "防火墙变更需经过审批。"},
        {"chunk_id": "b", "doc_id": "camera", "text": "摄像头升级需备份。"},
    ]
    path.write_text("".join(json.dumps(chunk) + "\n" for chunk in chunks), encoding="utf-8")
    collection = "ist_cli_smoke_" + uuid.uuid4().hex[:12]
    os.environ.update(AEGIS__VECTOR__BACKEND="milvus", AEGIS__VECTOR__COLLECTION=collection,
                      AEGIS__VECTOR__CORPUS_PATH=str(path), AEGIS__VECTOR__MILVUS_URI=os.environ.get("IST_MILVUS_SMOKE_URI", "http://127.0.0.1:19530"))
    container = build_container(load_settings())
    retriever = HybridCyberGraphRAG(container).global_
    retriever._milvus_request("collections/create", {"dimension": 1024, "metricType": "COSINE"})
    try:
        command = [sys.executable, "-m", "campus_aegis.cli", "index-knowledge"]
        for _ in range(2):
            result = subprocess.check_output(command, text=True, timeout=40)
            assert json.loads(result)["indexed_chunks"] == 2
        response = retriever.retrieve("防火墙审批", include_communities=False)
        hits = response["vector_hits"]
        assert hits[0]["doc_id"] == "firewall"
        print(json.dumps({"indexed_chunks": 2, "index_runs": 2, "top_document": hits[0]["doc_id"], "embedding_backend": response["embedding_backend"],
                          "vector_backend": response["vector_backend"]}))
    finally:
        retriever._milvus_request("collections/drop", {})
        container.close_resources()
