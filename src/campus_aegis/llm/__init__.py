"""T7 大模型/RAG 辅助决策与可解释预警（设计方案 §5.7）。"""

from campus_aegis.llm.gateway import LlmGateway, LlmResponse, build_llm_gateway
from campus_aegis.llm.providers.base import LlmProvider

__all__ = ["LlmGateway", "LlmResponse", "build_llm_gateway", "LlmProvider"]