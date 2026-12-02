"""vLLM 私有化主力模型（设计方案 §5.7.3 / §9）。

真实 OpenAI 兼容客户端（``llm.vllm_base_url``，默认 Qwen2.5-72B-Instruct）：
- 内网私有服务，D4 气隙允许（不产生出域流量）；默认不信任环境代理；
- 结构化输出走 ``response_format=json_object``（vLLM 引导解码），严格 JSON 解析；
- 调用失败抛 ``LlmGatewayError``，由网关统一降级/审计；``health`` 不做网络调用。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.llm.providers.base import LlmProvider, ProviderCapability
from campus_aegis.llm.providers.openai_compat import OpenAiCompatibleClient


class VllmProvider(LlmProvider):
    name = "vllm"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.llm.vllm_base_url
        self.model = settings.llm.model_main
        self.timeout = settings.llm.timeout_s
        self._client = OpenAiCompatibleClient(
            base_url=self.base_url,
            model=self.model,
            timeout_s=self.timeout,
            api_key=settings.llm.local_model_api_key.get_secret_value() if settings.llm.local_model_api_key else None,
            proxy=settings.llm.local_model_proxy,
        )

    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None, temperature: float = 0.1, purpose: str = "generic") -> dict[str, Any]:
        return self._client.complete(
            prompt, schema=schema, temperature=temperature,
            max_tokens=self.settings.llm.guardrails.max_output_tokens,
        )

    def verify_connection(self) -> dict[str, Any]:
        return self._client.verify_connection()

    def close(self) -> None:
        self._client.close()

    def capability(self) -> ProviderCapability:
        return ProviderCapability(
            name=self.name, model=self.model, supports_json_schema=True, supports_streaming=True,
            max_output_tokens=self.settings.llm.guardrails.max_output_tokens,
            local=True, quantization=self.settings.llm.quantization,
        )

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "configured", "base_url": self.base_url,
                "model": self.model, "quantization": self.settings.llm.quantization}
