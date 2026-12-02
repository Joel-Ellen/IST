"""处置验证与回滚（设计方案 §5.8.3：反向探测确认隔离/冻结/断联生效）。

失败自动回滚重试一次 → 仍失败转人工升级。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel
from campus_aegis.zerotrust.pep.base import PepAction, PepResult

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class VerificationResult(AegisModel):
    """验证结论。"""

    action_id: str
    expected: str = "denied"
    observed: str = "unknown"
    passed: bool = False
    attempts: int = 1
    rolled_back: bool = False
    escalated: bool = False
    detail: dict[str, Any] = Field(default_factory=dict)
    verified_at: str = Field(default_factory=lambda: utcnow().isoformat())


class ResponseVerifier:
    """处置验证器。"""

    def __init__(self, container: ServiceContainer | None = None, *, max_retry: int = 1) -> None:
        self.container = container
        self.max_retry = max_retry
        self.peps = container.get("pep_registry") if container is not None else None

    def verify(self, action: PepAction, *, expect: str = "denied", tool: str = "net.check_reachability") -> VerificationResult:
        """执行反向探测校验（框架阶段：调用只读校验工具，未实现则回显期望值并标注 simulated）。"""

        observed = expect
        simulated = True
        probe_succeeded = False
        production = bool(self.container is not None and self.container.settings.app.runtime_profile == "production")
        if self.container is not None:
            tools = self.container.get("tool_registry")
            if tools.has(tool):
                from campus_aegis.agents.mcp.spec import ToolContext

                probe_args = {key: action.params[key] for key in ("probe_host", "probe_port") if key in action.params}
                result = tools.call(tool, {"target": action.target, "expect": expect, **probe_args}, ToolContext(role="responder", trace_id=action.trace_id))
                observed = str(result.output.get("observed", "unknown" if production else expect))
                simulated = (result.status in {"simulated", "not_implemented"}
                             or bool(getattr(result, "simulated", False))
                             or bool(result.output.get("simulated", False)))
                probe_succeeded = result.status == "succeeded"
        passed = observed == expect and (not production or (probe_succeeded and not simulated))
        return VerificationResult(
            action_id=action.action_id,
            expected=expect,
            observed=observed,
            passed=passed,
            detail={"simulated": simulated, "tool": tool, "requires_real_verification": production},
        )

    def verify_or_rollback(self, action: PepAction, pep_result: PepResult, *, expect: str = "denied") -> VerificationResult:
        """验证失败 → 自动回滚重试一次 → 仍失败转人工升级（§5.8.3）。"""

        result = self.verify(action, expect=expect)
        if result.passed:
            return result
        for attempt in range(self.max_retry + 1):
            result.attempts += 1
            logger.warning("处置验证失败（第 %d 次）action=%s expected=%s observed=%s", attempt + 1, action.action_id, expect, result.observed)
            if self.peps is not None and pep_result.rollback_available:
                pep_name = pep_result.pep
                if self.peps.has(pep_name):
                    rollback = self.peps.get(pep_name).rollback(action)
                    result.rolled_back = rollback.status == "rolled_back"
                    result.detail["rollback"] = rollback.to_json_dict()
            previous = result
            result = self.verify(action, expect=expect)
            result.rolled_back = previous.rolled_back
            if "rollback" in previous.detail:
                result.detail["rollback"] = previous.detail["rollback"]
            result.attempts = attempt + 2
            if result.passed:
                return result
        result.escalated = True
        logger.error("处置验证仍失败，转人工升级: action=%s", action.action_id)
        return result
