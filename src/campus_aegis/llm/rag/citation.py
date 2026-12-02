"""引用溯源校验（设计方案 §5.7.2 Citation Verification：拦截无出处断言）。"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from campus_aegis.core.errors import CitationVerificationError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


class CitationVerifier:
    """校验模型输出的每个断言是否带回可核验的片段 ID。"""

    def __init__(self, *, known_chunk_ids: Iterable[str] = ()) -> None:
        self._known: set[str] = set(known_chunk_ids)

    def register(self, chunk_ids: Iterable[str]) -> None:
        self._known.update(chunk_ids)

    def verify(self, output: dict[str, Any], *, strict: bool = False) -> dict[str, Any]:
        """返回校验报告；strict=True 时无出处断言直接抛错。"""

        citations = list(output.get("citations") or [])
        assertion = output.get("conclusion") or output.get("label") or output.get("summary")
        unknown = [c for c in citations if self._known and c not in self._known]
        report = {
            "has_assertion": bool(assertion),
            "citation_count": len(citations),
            "unknown_citations": unknown,
            "passed": bool(not assertion or citations) and not unknown,
        }
        if strict and not report["passed"]:
            raise CitationVerificationError(
                "存在无出处断言或未知引用片段 ID",
                detail={"citations": citations[:10], "unknown": unknown[:10]},
            )
        if not report["passed"]:
            logger.warning("引用校验未通过: %s", report)
        return report