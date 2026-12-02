"""OpenAI 兼容模型客户端（vLLM / 边缘 7B 共用；§5.7.3 / §9）。

与云端 MaaS 客户端不同，本客户端面向**内网私有模型服务**：无 API Key（可选）、
允许在 D4 气隙内使用（不产生出域流量）、默认不信任环境代理。

接口契约：``POST {base}/chat/completions``；结构化输出优先 ``response_format={"type":"json_object"}``
（vLLM 引导解码），返回内容严格 JSON 解析，围栏剥离但不做宽松猜测。
"""

from __future__ import annotations

import json
from typing import Any

from campus_aegis.core.errors import ConfigurationError, LlmGatewayError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


def _strip_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        first_newline = stripped.find("\n")
        if first_newline != -1:
            stripped = stripped[first_newline + 1:]
        if stripped.rstrip().endswith("```"):
            stripped = stripped.rstrip()[:-3]
        stripped = stripped.strip()
    return stripped


class OpenAiCompatibleClient:
    """内网 OpenAI 兼容服务客户端（vLLM / 边缘模型）。"""

    def __init__(self, *, base_url: str, model: str, timeout_s: float,
                 api_key: str | None = None, proxy: str | None = None,
                 headers: dict[str, str] | None = None) -> None:
        if not base_url or not model:
            raise ConfigurationError("OpenAI 兼容模型服务需要 base_url 与 model")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s
        self.api_key = api_key
        self.proxy = proxy
        self.headers = dict(headers or {})
        self._client = None

    def _get_client(self):
        if self._client is None:
            import httpx

            headers = {"Content-Type": "application/json", **self.headers}
            if self.api_key:
                headers.setdefault("Authorization", f"Bearer {self.api_key}")
            self._client = httpx.Client(
                timeout=self.timeout_s,
                trust_env=False,
                headers=headers,
                proxy=self.proxy or None,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None,
                 temperature: float = 0.1, max_tokens: int = 4096) -> dict[str, Any]:
        client = self._get_client()
        content = prompt
        if schema is not None:
            content = (
                f"{prompt}\n\n【输出要求】只输出一个符合以下 JSON Schema 的 JSON 对象，"
                f"不要输出解释或其他文本：\n{json.dumps(schema, ensure_ascii=False)}"
            )
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "user", "content": content}],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if schema is not None:
            payload["response_format"] = {"type": "json_object"}
        try:
            response = client.post(f"{self.base_url}/chat/completions", json=payload)
        except Exception as exc:  # 连接/超时
            raise LlmGatewayError(f"私有模型服务不可达（{type(exc).__name__}: {exc}）") from exc
        if response.status_code != 200:
            raise LlmGatewayError(f"私有模型服务 HTTP {response.status_code}: {response.text[:300]}")
        try:
            data = response.json()
        except ValueError as exc:
            raise LlmGatewayError("私有模型服务响应不是合法 JSON") from exc
        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise LlmGatewayError("私有模型服务响应缺少 choices")
        message = (choices[0] or {}).get("message") or {}
        text = message.get("content")
        if not isinstance(text, str) or not text.strip():
            raise LlmGatewayError("私有模型服务返回空内容")
        try:
            parsed = json.loads(_strip_fences(text))
        except json.JSONDecodeError as exc:
            raise LlmGatewayError("私有模型返回内容不是合法 JSON") from exc
        if not isinstance(parsed, dict):
            raise LlmGatewayError("私有模型返回 JSON 不是对象")
        return parsed

    def verify_connection(self) -> dict[str, Any]:
        """显式探测：GET /models；若端点不支持则做一次最小补全。"""

        client = self._get_client()
        try:
            response = client.get(f"{self.base_url}/models")
            if response.status_code == 200:
                data = response.json() if response.content else {}
                models = [item.get("id") for item in (data or {}).get("data", []) if isinstance(item, dict)]
                return {"reachable": True, "model": self.model, "models": models[:20],
                        "probe": "models_endpoint"}
        except Exception:  # noqa: BLE001 - 回退最小补全
            pass
        output = self.complete("回复 ok", schema=None, temperature=0.0, max_tokens=32)
        return {"reachable": True, "model": self.model, "probe": "minimal_completion", "output": output}
