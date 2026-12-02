"""模型服务提供方（设计方案 §5.7.3：私有化主力 + 7B 边缘 + 云端备用）。"""

from campus_aegis.llm.providers.base import LlmProvider, ProviderCapability
from campus_aegis.llm.providers.cloud import CloudProvider
from campus_aegis.llm.providers.echo import EchoStubProvider
from campus_aegis.llm.providers.edge import EdgeModelProvider
from campus_aegis.llm.providers.vllm import VllmProvider

__all__ = ["LlmProvider", "ProviderCapability", "EchoStubProvider", "VllmProvider", "EdgeModelProvider", "CloudProvider"]