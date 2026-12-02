"""引用核验（§5.7.2 Citation Verification：所有断言可追溯到真实日志／规则／片段）。

与网关旧版"只检查 citations 字段是否存在"相比，本模块逐条核验引用对象：

- ``evidence``：必须真实存在于证据库、摘要完好（防篡改）、若带 ``excerpt`` 则必须与
  脱敏后内容一致（模型看到的就是脱敏内容）；
- ``rule``：必须存在于指纹规则库；
- ``log`` / ``fragment``：外部原文无法在平台内核验全文，只做结构校验（ref 与 excerpt
  均非空），状态记为 ``structural`` 并在报告中显式区分——不冒充"已核实原文"。

任何 ``missing`` / ``excerpt_mismatch`` / ``unauthorized`` / 结构非法都会使整体
``verified=False``；存在结论性断言却完全没有引用同样是未通过。
"""

from __future__ import annotations

import json
from typing import Any

from campus_aegis.core.errors import ConflictError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)

CITATION_TYPES = {"evidence", "rule", "log", "fragment"}
MAX_CITATIONS = 50


class CitationVerifier:
    """逐条引用核验器（容器可达时对接证据库与指纹规则库）。"""

    def __init__(self, container: Any = None) -> None:
        self.container = container

    def verify(self, output: dict[str, Any], *, actor: str = "llm_gateway",
               role: str = "auditor", purpose: str = "audit") -> dict[str, Any]:
        """返回 {"verified": bool, "citations": [...], "reason": str|None}。"""

        citations = output.get("citations") if isinstance(output, dict) else None
        conclusion = (output.get("conclusion") or output.get("label")) if isinstance(output, dict) else None
        if conclusion and not citations:
            return {"verified": False, "citations": [], "reason": "no_source_assertion"}
        if citations is None:
            return {"verified": True, "citations": [], "reason": None}
        if not isinstance(citations, list):
            return {"verified": False, "citations": [], "reason": "citations_not_list"}
        if len(citations) > MAX_CITATIONS:
            return {"verified": False, "citations": [], "reason": "too_many_citations"}

        results: list[dict[str, Any]] = []
        for index, citation in enumerate(citations):
            results.append(self._verify_one(index, citation, actor=actor, role=role, purpose=purpose))
        failed = [r for r in results if r["status"] not in {"verified", "structural"}]
        return {
            "verified": not failed,
            "citations": results,
            "reason": None if not failed else f"{len(failed)}/{len(results)} 条引用未通过",
        }

    # -- 单条 -------------------------------------------------------------------------
    def _verify_one(self, index: int, citation: Any, *, actor: str, role: str, purpose: str) -> dict[str, Any]:
        if not isinstance(citation, dict):
            return {"index": index, "status": "invalid", "reason": "citation_not_object"}
        kind = str(citation.get("type") or "").lower()
        ref = citation.get("ref")
        excerpt = citation.get("excerpt")
        if kind not in CITATION_TYPES:
            return {"index": index, "status": "invalid", "reason": "unknown_type", "type": kind}
        if not isinstance(ref, str) or not ref.strip():
            return {"index": index, "status": "invalid", "reason": "missing_ref", "type": kind}
        if excerpt is not None and not isinstance(excerpt, str):
            return {"index": index, "status": "invalid", "reason": "excerpt_not_string", "type": kind}

        if kind == "evidence":
            if self.container is None:
                return {"index": index, "status": "structural", "type": kind, "ref": ref,
                        "note": "no_container: 仅结构校验"}
            store = self.container.get("evidence_store")
            try:
                result = store.verify_citation(ref, excerpt=excerpt, actor=actor, role=role, purpose=purpose)
            except ConflictError:
                # 证据摘要不一致 = 篡改，必须作为最高级事件上抛（M19），不得降级成普通状态
                raise
            except Exception as exc:  # 证据库瞬时故障不得把引用误判为通过
                logger.warning("引用核验时证据库异常: %s", exc)
                return {"index": index, "status": "error", "type": kind, "ref": ref,
                        "reason": f"{type(exc).__name__}: {exc}"}
            return {"index": index, "type": kind, "ref": ref, **result}

        if kind == "rule":
            if self.container is None:
                return {"index": index, "status": "structural", "type": kind, "ref": ref}
            library = self.container.get("fingerprint_library")
            try:
                rule = library.get(ref)
            except Exception:
                rule = None
            if rule is None:
                return {"index": index, "status": "missing", "type": kind, "ref": ref}
            return {"index": index, "status": "verified", "type": kind, "ref": ref}

        # log / fragment：外部原文无法在平台内核验全文 → 结构校验，状态显式标注 structural
        if not isinstance(excerpt, str) or not excerpt.strip():
            return {"index": index, "status": "invalid", "reason": "missing_excerpt", "type": kind, "ref": ref}
        return {"index": index, "status": "structural", "type": kind, "ref": ref,
                "note": "外部原文仅结构校验，未核对全文"}


def citation_digest(report: dict[str, Any]) -> str:
    """引用报告摘要（写入审计，便于事后追溯本次核验内容）。"""

    import hashlib

    return hashlib.sha256(json.dumps(report, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
