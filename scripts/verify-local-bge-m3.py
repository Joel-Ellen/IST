"""Check real BGE-M3 outputs through the application embedding client."""
import json
import math
import os
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.llm.rag.global_vector import GlobalVectorRetriever, cosine

root = Path(__file__).resolve().parents[1]
model = Path(os.environ.get("IST_BGE_M3_MODEL", "C:/IST-Lab/models/bge-m3-5617a9f"))
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
settings = load_settings(use_env=False)
settings.vector.backend = "milvus"
settings.vector.embedding_model = "BAAI/bge-m3"
settings.vector.embedding_endpoint = f"http://127.0.0.1:{port}/v1"
retriever = GlobalVectorRetriever(SimpleNamespace(settings=settings))
output = root / "var/local-lab/bootstrap/bge-m3-server.log"
with output.open("wb") as log, subprocess.Popen(
    ["python", str(root / "scripts/local-bge-m3-onnx.py"), str(model), "--port", str(port)],
    stdout=log, stderr=subprocess.STDOUT,
) as server:
    try:
        for attempt in range(60):
            if server.poll() is not None:
                raise RuntimeError(f"BGE-M3 process failed, see {output}")
            try:
                vectors = retriever._embed(["防火墙变更审批", "修改防火墙策略需要审批。", "如何栽培番茄。"])
                break
            except ConfigurationError:
                if attempt == 59:
                    raise
                time.sleep(1)
        matching = cosine(vectors[0], vectors[1])
        unrelated = cosine(vectors[0], vectors[2])
        assert matching > unrelated and all(math.isclose(cosine(v, v), 1, abs_tol=1e-5) for v in vectors)
        print(json.dumps({"model": settings.vector.embedding_model, "dimensions": len(vectors[0]),
                          "matching_similarity": round(matching, 6), "unrelated_similarity": round(unrelated, 6)}))
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=10)
