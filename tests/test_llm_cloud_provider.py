"""云端模型提供方：线级桩（OpenAI 兼容 chat/completions 形态）与真实服务门控测试。

真实服务实测记录（2026-11-17，见 docs/llm-cloud-provider.md）：端点间歇可达、
Bearer 鉴权通过、模型 ID 校验返回真实错误、generalv3.5 一次性成功后持续 11200——
真实验收需用户确认模型开通与网络稳定。本文件不冒充真实服务验证。
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, LlmGatewayError, PermissionDeniedError
from campus_aegis.llm.providers.cloud import CloudProvider

CHAT_RESPONSE = {
    "choices": [{"message": {"role": "assistant", "content": '{"answer": "2"}'}}],
}


class WireServer:
    def __init__(self, wire):
        self._wire = wire

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length)) if length else {}
                status, payload = self.server.wire(self.path, self.headers, body)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.wire = wire  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> WireServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def settings_for(base_url: str):
    settings = load_settings()
    settings.llm.provider = "cloud"
    settings.llm.model_cloud = "spark-x2.6-4b"
    settings.llm.cloud_base_url = base_url
    settings.llm.cloud_api_key = "test-key"  # type: ignore[assignment]
    settings.llm.timeout_s = 5
    settings.llm.cloud_max_retries = 1
    return settings


def test_complete_parses_structured_output_and_sends_bearer():
    seen = {}

    def wire(path, headers, body):
        seen.update({"path": path, "auth": headers.get("Authorization"), "body": body})
        return 200, CHAT_RESPONSE

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        result = provider.complete("1+1=?", schema={"type": "object"})
        assert result == {"answer": "2"}
        assert seen["path"] == "/chat/completions"
        assert seen["auth"] == "Bearer test-key"
        assert seen["body"]["model"] == "spark-x2.6-4b"
        assert seen["body"]["max_completion_tokens"] > 0
        assert "temperature" not in seen["body"]  # MaaS v2：temperature 固定值，不显式传入
        assert seen["body"]["thinking"] == {"type": "disabled"}
        assert "JSON Schema" in seen["body"]["messages"][0]["content"]  # schema 追加进 prompt
    finally:
        server.stop()


def test_no_schema_keeps_plain_prompt():
    seen = {}

    def wire(path, headers, body):
        seen["body"] = body
        return 200, CHAT_RESPONSE

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        provider.complete("hi")
        assert seen["body"]["messages"][0]["content"] == "hi"
        assert "JSON Schema" not in seen["body"]["messages"][0]["content"]
    finally:
        server.stop()


def test_retry_on_500_then_success():
    attempts = []

    def wire(path, headers, body):
        attempts.append(1)
        if len(attempts) == 1:
            return 500, {"error": {"code": "10000", "message": "boom"}}
        return 200, CHAT_RESPONSE

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        assert provider.complete("hi") == {"answer": "2"}
        assert len(attempts) == 2 and provider._stats["retries"] == 1
    finally:
        server.stop()


def test_4xx_not_retried_and_error_carries_api_message():
    attempts = []

    def wire(path, headers, body):
        attempts.append(1)
        return 400, {"error": {"code": "10005", "message": "invalid param model"}}

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        with pytest.raises(LlmGatewayError, match="10005|invalid param"):
            provider.complete("hi")
        assert len(attempts) == 1
    finally:
        server.stop()


def test_invalid_json_content_rejected():
    def wire(path, headers, body):
        return 200, {"choices": [{"message": {"content": "不是 JSON"}}]}

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        with pytest.raises(LlmGatewayError, match="合法 JSON"):
            provider.complete("hi", schema={"type": "object"})
    finally:
        server.stop()


def test_missing_key_or_model_is_configuration_error():
    settings = settings_for("http://127.0.0.1:1")
    settings.llm.cloud_api_key = None
    with pytest.raises(ConfigurationError, match="cloud_api_key"):
        CloudProvider(settings).complete("hi")
    settings.llm.cloud_api_key = "k"  # type: ignore[assignment]
    settings.llm.model_cloud = ""
    with pytest.raises(ConfigurationError, match="model_cloud"):
        CloudProvider(settings).complete("hi")


def test_thinking_config_auto_omits_thinking_param():
    seen = {}

    def wire(path, headers, body):
        seen["body"] = body
        return 200, CHAT_RESPONSE

    server = WireServer(wire).start()
    try:
        settings = settings_for(server.url)
        settings.llm.cloud_thinking = "auto"
        provider = CloudProvider(settings)
        provider.complete("hi")
        assert "thinking" not in seen["body"]  # auto = 由模型自判，不传
    finally:
        server.stop()


def test_reasoning_only_content_gives_actionable_error():
    def wire(path, headers, body):
        return 200, {"choices": [{"message": {"content": "", "reasoning_content": "思考中..."}}]}

    server = WireServer(wire).start()
    try:
        provider = CloudProvider(settings_for(server.url))
        with pytest.raises(LlmGatewayError, match="cloud_thinking"):
            provider.complete("hi")
    finally:
        server.stop()


def test_airgap_mode_denies_egress(monkeypatch, tmp_path):
    settings = settings_for("http://127.0.0.1:1")
    from campus_aegis.core.constants import DeploymentMode

    settings.app.deployment_mode = DeploymentMode.D4_AIRGAP
    with pytest.raises(PermissionDeniedError, match="气隙"):
        CloudProvider(settings).complete("hi")


def test_health_is_local_without_network():
    settings = settings_for("http://127.0.0.1:1")
    health = CloudProvider(settings).health()
    assert health["status"] == "configured" and health["verified"] is False
    settings.llm.cloud_api_key = None
    assert CloudProvider(settings).health()["status"] == "unconfigured"


def test_real_service_gated_by_env():
    """真实服务验证：AEGIS_TEST_LLM_API_KEY + AEGIS_TEST_LLM_MODEL 才执行，默认跳过。"""

    api_key = os.getenv("AEGIS_TEST_LLM_API_KEY")
    model = os.getenv("AEGIS_TEST_LLM_MODEL")
    if not (api_key and model):
        if os.getenv("AEGIS_REQUIRE_LLM_TESTS") == "1":
            pytest.fail("LLM 真实服务测试要求配置 AEGIS_TEST_LLM_API_KEY 与 AEGIS_TEST_LLM_MODEL")
        pytest.skip("AEGIS_TEST_LLM_API_KEY / AEGIS_TEST_LLM_MODEL 未配置")
    settings = load_settings()
    settings.llm.provider = "cloud"
    settings.llm.model_cloud = model
    settings.llm.cloud_api_key = api_key  # type: ignore[assignment]
    settings.llm.timeout_s = 60
    provider = CloudProvider(settings)
    result = provider.complete('请用 JSON 回答：{"answer": "1+1 等于几"}', schema={"type": "object"})
    assert isinstance(result, dict) and "answer" in result
