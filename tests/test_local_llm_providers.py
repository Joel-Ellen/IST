"""vLLM / 边缘模型真实客户端：OpenAI 兼容协议、结构化输出与探测（§5.7.3）。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import LlmGatewayError
from campus_aegis.llm.providers.edge import EdgeModelProvider
from campus_aegis.llm.providers.vllm import VllmProvider


class WireServer:
    def __init__(self, handler):
        self._handler = handler

        class Handler(BaseHTTPRequestHandler):
            def _serve(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw) if raw else None
                status, payload = self.server.wire(method, self.path, body)
                data = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                self._serve("POST")

            def do_GET(self):  # noqa: N802
                self._serve("GET")

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.wire = handler  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/v1"

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()


def settings_for(base_url: str, *, edge_url: str | None = None):
    settings = load_settings()
    settings.llm.vllm_base_url = base_url
    settings.llm.edge_base_url = edge_url or base_url
    settings.llm.timeout_s = 5
    return settings


def chat_response(content: str):
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def test_vllm_chat_completion_with_json_schema():
    seen = {}

    def handler(method, path, body):
        seen["path"], seen["body"] = path, body
        return 200, chat_response('```json\n{"answer": "ok"}\n```')

    server = WireServer(handler).start()
    try:
        provider = VllmProvider(settings_for(server.url))
        result = provider.complete("问题", schema={"answer": "string"})
        assert result == {"answer": "ok"}
        assert seen["path"] == "/v1/chat/completions"
        assert seen["body"]["model"] == "Qwen2.5-72B-Instruct"
        assert seen["body"]["response_format"] == {"type": "json_object"}
        assert "JSON Schema" in seen["body"]["messages"][0]["content"]
    finally:
        server.stop()


def test_edge_provider_uses_edge_model_and_caps_tokens():
    seen = {}

    def handler(method, path, body):
        seen["body"] = body
        return 200, chat_response('{"ok": true}')

    server = WireServer(handler).start()
    try:
        settings = settings_for(server.url)
        settings.llm.model_edge = "Qwen2.5-7B-Instruct-AWQ"
        provider = EdgeModelProvider(settings)
        assert provider.complete("hi", schema={"ok": "boolean"}) == {"ok": True}
        assert seen["body"]["model"] == "Qwen2.5-7B-Instruct-AWQ"
        assert seen["body"]["max_tokens"] <= 2048
    finally:
        server.stop()


def test_verify_connection_prefers_models_endpoint():
    def handler(method, path, body):
        assert path == "/v1/models"
        return 200, {"data": [{"id": "Qwen2.5-72B-Instruct"}]}

    server = WireServer(handler).start()
    try:
        result = VllmProvider(settings_for(server.url)).verify_connection()
        assert result["reachable"] is True
        assert result["models"] == ["Qwen2.5-72B-Instruct"]
        assert result["probe"] == "models_endpoint"
    finally:
        server.stop()


def test_invalid_json_and_http_errors_are_gateway_errors():
    state = {"mode": "bad-json"}

    def handler(method, path, body):
        if state["mode"] == "bad-json":
            return 200, chat_response("not json")
        return 500, {"error": "boom"}

    server = WireServer(handler).start()
    try:
        provider = VllmProvider(settings_for(server.url))
        with pytest.raises(LlmGatewayError, match="合法 JSON"):
            provider.complete("hi", schema={"x": "string"})
        state["mode"] = "http-500"
        with pytest.raises(LlmGatewayError, match="HTTP 500"):
            provider.complete("hi")
    finally:
        server.stop()


def test_health_is_local_without_network():
    settings = settings_for("http://127.0.0.1:1")
    assert VllmProvider(settings).health()["status"] == "configured"
    assert EdgeModelProvider(settings).health()["status"] == "configured"
