"""模型提供方抽象。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from campus_aegis.models.base import AegisModel


class ProviderCapability(AegisModel):
    """提供方能力声明。"""

    name: str
    model: str = ""
    supports_json_schema: bool = True
    supports_streaming: bool = False
    max_output_tokens: int = 4096
    local: bool = True  # D3/D4：出校/出域管控
    quantization: str = "none"


class LlmProvider(ABC):
    """模型服务接口（vLLM / 边缘 7B / 云端备用 / echo 桩）。"""

    name: str = "abstract"

    @abstractmethod
    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None, temperature: float = 0.1, purpose: str = "generic") -> dict[str, Any]:
        """返回结构化输出（JSON 强约束，§5.7.3）。"""

    @abstractmethod
    def capability(self) -> ProviderCapability: ...

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "unknown"}