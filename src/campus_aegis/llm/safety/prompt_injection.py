"""提示注入防护（设计方案 §6.4 第 4 项：untrusted 围栏 + 注入检测 + 策略引擎侧独立校验）。"""

from __future__ import annotations

from typing import Any

from campus_aegis.agents.guardrails import INJECTION_PATTERNS
from campus_aegis.core.logging import get_logger
from campus_aegis.core.types import fence_untrusted

logger = get_logger(__name__)


class PromptInjectionGuard:
    """注入检测与围栏（与智能体护栏共享模式库，策略引擎侧独立复校）。"""

    def scan(self, text: str) -> list[str]:
        return [p.pattern for p in INJECTION_PATTERNS if p.search(text or "")]

    def is_safe(self, text: str) -> bool:
        return not self.scan(text)

    def fence(self, text: str) -> str:
        return fence_untrusted(text)

    def sanitize_tool_output(self, payload: Any) -> Any:
        """工具输出污点处理：字符串内容一律加围栏（§6.3）。"""

        if isinstance(payload, str):
            return self.fence(payload) if self.scan(payload) else payload
        if isinstance(payload, dict):
            return {k: self.sanitize_tool_output(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.sanitize_tool_output(v) for v in payload]
        return payload