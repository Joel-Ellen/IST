"""边缘 7B 模型（设计方案 §4.5 D2 / §5.7.3）。

用于边缘轻探针本地闭环（72h 自治、快路径不等中心大模型）。真实实现为内网
OpenAI 兼容客户端（``llm.edge_base_url``，默认 Qwen2.5-7B-Instruct 量化）；
允许 D4 气隙内运行，不产生出域流量。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.llm.providers.base import LlmProvider, ProviderCapability
from campus_aegis.llm.providers.openai_compat import OpenAiCompatibleClient


class EdgeModelProvider(LlmProvider):
    name = "edge"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.model = settings.llm.model_edge
        self.base_url = settings.llm.edge_base_url
        self._client = OpenAiCompatibleClient(
            base_url=self.base_url,
            model=self.model,
            timeout_s=settings.llm.timeout_s,
            api_key=settings.llm.local_model_api_key.get_secret_value() if settings.llm.local_model_api_key else None,
            proxy=settings.llm.local_model_proxy,
        )

    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None, temperature: float = 0.1, purpose: str = "generic") -> dict[str, Any]:
        return self._client.complete(prompt, schema=schema, temperature=temperature,
                                     max_tokens=min(2048, self.settings.llm.guardrails.max_output_tokens))

    def verify_connection(self) -> dict[str, Any]:
        return self._client.verify_connection()

    def close(self) -> None:
        self._client.close()

    def capability(self) -> ProviderCapability:
        return ProviderCapability(name=self.name, model=self.model, supports_json_schema=True,
                                  local=True, max_output_tokens=2048,
                                  quantization=self.settings.llm.quantization)

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "configured", "base_url": self.base_url,
                "model": self.model}
