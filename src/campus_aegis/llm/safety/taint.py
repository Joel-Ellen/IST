"""污点跟踪（设计方案 §6.3：外部内容标记 untrusted，入提示加隔离围栏）。"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from campus_aegis.core.errors import TaintedInputError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


class TaintTracker:
    """跟踪 untrusted 数据流，禁止其直接驱动高危动作参数。"""

    def __init__(self) -> None:
        self._tainted: set[str] = set()
        self._violations: list[dict[str, Any]] = []

    def mark(self, key: str, *, source: str = "external") -> None:
        self._tainted.add(key)
        logger.debug("污点标记 %s（source=%s）", key, source)

    def mark_many(self, keys: Iterable[str], *, source: str = "external") -> None:
        for key in keys:
            self.mark(key, source=source)

    def is_tainted(self, key: str) -> bool:
        return key in self._tainted

    def clear(self, key: str | None = None) -> None:
        if key is None:
            self._tainted.clear()
        else:
            self._tainted.discard(key)

    def assert_clean_for_high_risk(self, params: dict[str, Any], *, tool: str) -> None:
        """高危动作参数不得直接来自 untrusted 内容（策略引擎侧独立校验，§6.4）。"""

        dirty = [k for k in params if self.is_tainted(str(k)) or self.is_tainted(str(params[k]))]
        if dirty:
            self._violations.append({"tool": tool, "keys": dirty})
            raise TaintedInputError(
                f"高危工具 {tool} 的参数包含 untrusted 污点数据: {dirty}",
                detail={"design_ref": "§6.3 / §6.4"},
            )

    def violations(self) -> list[dict[str, Any]]:
        return list(self._violations)

    def stats(self) -> dict[str, Any]:
        return {"tainted_keys": len(self._tainted), "violations": len(self._violations)}