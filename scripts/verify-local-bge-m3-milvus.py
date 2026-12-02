"""Verify the local BGE-M3 and Milvus through the project index/search path."""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

root = Path(__file__).resolve().parents[1]
wsl = ["wsl", "-d", "IST-Lab", "-u", "root", "--"]
name = "ist-milvus-standalone-1"
subprocess.run([*wsl, "docker", "start", name], check=True, stdout=subprocess.DEVNULL)
for _ in range(30):
    status = subprocess.check_output([*wsl, "docker", "inspect", name, "--format", "{{.State.Health.Status}}"], text=True)
    if status.strip() == "healthy":
        break
    time.sleep(1)
else:
    raise RuntimeError("Milvus did not become healthy")


class MilvusRelay(BaseHTTPRequestHandler):
    def do_POST(self):
        if not self.path.startswith("/v2/vectordb/"):
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 4 * 1024 * 1024:
            self.send_error(400)
            return
        result = subprocess.run(
            [*wsl, "docker", "exec", "-i", name, "curl", "-fsS", "--noproxy", "*", "-H", "Content-Type: application/json",
             "--data-binary", "@-", f"http://127.0.0.1:19530{self.path}"],
            input=self.rfile.read(size), capture_output=True, timeout=13,
        )
        if result.returncode:
            print(result.stderr.decode(errors="replace"), file=sys.stderr)
            self.send_error(502)
            return
        try:
            response = result.stdout.decode("utf-8", errors="replace")
            start = response.index("{")
            body = json.dumps(json.JSONDecoder().raw_decode(response[start:])[0]).encode()
        except ValueError:
            self.send_error(502)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    model_port = listener.getsockname()[1]
out = root / "var/local-lab/bootstrap/bge-m3-milvus-server.log"
with HTTPServer(("127.0.0.1", 0), MilvusRelay) as relay, out.open("wb") as log:
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    model = subprocess.Popen(
        [sys.executable, str(root / "scripts/local-bge-m3-onnx.py"),
         os.environ.get("IST_BGE_M3_MODEL", "C:/IST-Lab/models/bge-m3-5617a9f"),
         "--port", str(model_port)], stdout=log, stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(45):
            if model.poll() is not None:
                raise RuntimeError(f"Model server failed; see {out}")
            try:
                with socket.create_connection(("127.0.0.1", model_port), timeout=1):
                    break
            except OSError:
                time.sleep(1)
        else:
            raise RuntimeError("Model server did not start")
        env = {**os.environ, "PYTHONPATH": str(root / "src"),
               "IST_MILVUS_SMOKE_URI": f"http://127.0.0.1:{relay.server_port}",
               "AEGIS__VECTOR__EMBEDDING_ENDPOINT": f"http://127.0.0.1:{model_port}/v1",
               "AEGIS__VECTOR__EMBEDDING_MODEL": "BAAI/bge-m3"}
        subprocess.run([sys.executable, str(root / "scripts/verify-local-milvus-corpus.py")],
                       cwd=root, env=env, check=True, timeout=120)
    finally:
        relay.shutdown()
        if model.poll() is None:
            model.terminate()
            model.wait(timeout=10)
