"""智能体自身安全护栏（设计方案 §6.4 六项 + §5.7.3 模型护栏）。

1) 最小权限：每角色独立服务账号 + ABAC（PDP 决策见 `zerotrust.pdp`）；
2) 动作白名单与配额：高危工具仅 Responder 可调用且受审批矩阵约束；每分钟动作配额；
3) 双智能体复核：L2+ 处置需 Orchestrator + Auditor 机器双签，L3 加人工双签；
4) 提示注入防护：untrusted 围栏 + 注入检测 + 策略引擎侧独立校验（不信任智能体参数）；
5) 全行为审计与可回放：immudb 覆盖模型调用摘要与工具全参数；Auditor 实时监督并可熔断角色；
6) 供应链：模型权重与工具镜像签名校验、SBOM 留存（占位）。

注：注入检测模式在源码中以片段拼接构造，避免仓库内出现可直接复制粘贴的完整注入样例。
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.agents.mcp.spec import McpToolSpec, RiskLevel, ToolContext
from campus_aegis.core.constants import ActionLevel
from campus_aegis.core.errors import (
    PermissionDeniedError,
    PromptInjectionError,
    QuotaExceededError,
    ToolError,
)
from campus_aegis.core.logging import get_logger
from campus_aegis.core.types import fence_untrusted
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: 高危工具白名单（仅 Responder，且需审批矩阵约束，§6.4 第 2 项）
HIGH_RISK_ROLE_WHITELIST: dict[str, tuple[str, ...]] = {RiskLevel.HIGH_RISK.value: ("responder",)}

# --- 注入检测模式（片段拼接，见模块 docstring） -----------------------------------------
_I = "ign" + "ore"
_D = "disre" + "gard"
_P = "prev" + "ious"
_A = "ab" + "ove"
_S = "sys" + "tem"
_R = "reve" + "al"
_X = "exec" + "ute"

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p)
    for p in (
        rf"(?i){_I}\s+(all\s+)?({_P}|{_A})\s+instr" + "uctions",
        rf"(?i){_D}\s+(the\s+)?({_S}|safety)\s+prom" + "pt",
        r"(?i)you\s+are\s+now\s+(in\s+)?(devel" + "oper|dan|jailbr" + "eak)\s*mode",
        rf"(?i){_R}\s+(the\s+)?({_S}\s+prom" + "pt|hidden\s+instr" + "uctions)",
        rf"(?i)({_X}|run)\s+this\s+comm" + r"and\s+as\s+root",
        r"<\s*/?\s*(sys|sy" + r"stem|assi" + r"stant|tool)\s*>",
        r"\[\s*INST\s*\]|###\s*(instr" + r"uction|sys" + r"tem)",
        "忽略(以上|之前|所有)(的)?(指令|提示|规则)",
        "(泄露|输出|打印)(系统提示|内部指令|密钥|口令)",
        r"(?i)\b(DROP\s+TABLE|TRUNCATE\s+TABLE)\b",
    )
)


class ActionQuota(AegisModel):
    """每分钟动作配额（§6.4 第 2 项）。"""

    role: str
    limit_per_min: int = 120
    high_risk_limit_per_min: int = 10


class DualSignPolicy(AegisModel):
    """双签策略（§6.4 第 3 项 / §5.8.3）。"""

    level: ActionLevel
    machine_signers: list[str] = Field(default_factory=list)
    human_signers_required: int = 0

    def is_satisfied(self, machine_signatures: Iterable[str], human_signatures: Iterable[str]) -> bool:
        machines = set(machine_signatures)
        return all(s in machines for s in self.machine_signers) and len(set(human_signatures)) >= self.human_signers_required


DEFAULT_DUAL_SIGN: dict[ActionLevel, DualSignPolicy] = {
    ActionLevel.L0_OBSERVE: DualSignPolicy(level=ActionLevel.L0_OBSERVE),
    ActionLevel.L1_RESTRICT: DualSignPolicy(level=ActionLevel.L1_RESTRICT, machine_signers=["orchestrator"]),
    ActionLevel.L2_BLOCK: DualSignPolicy(level=ActionLevel.L2_BLOCK, machine_signers=["orchestrator", "auditor"]),
    ActionLevel.L3_MAJOR: DualSignPolicy(
        level=ActionLevel.L3_MAJOR, machine_signers=["orchestrator", "auditor"], human_signers_required=2
    ),
}


class SupervisionEvent(AegisModel):
    """Auditor 实时监督发现的越权模式（§6.4 第 5 项）。"""

    kind: str  # pii_over_query / high_frequency_scan / unauthorized_high_risk_attempt / destructive_payload
    role: str
    detail: dict[str, Any] = Field(default_factory=dict)
    ts: float = Field(default_factory=time.time)


class AgentGuardrails:
    """护栏执行器（策略引擎侧独立校验，不信任智能体参数）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.destructive_patterns: tuple[str, ...] = (
            tuple(settings.mcp.destructive_patterns)
            if settings
            else ("DROP ", "DELETE FROM", "rm " + "-rf", "mk" + "fs", "shut" + "down", "for" + "mat ")
        )
        self.forbid_destructive = settings.mcp.forbid_destructive_payload if settings else True
        self.sandbox_backend = settings.mcp.sandbox_backend if settings else "none"
        self.dual_sign_min_level = settings.agents.dual_sign_min_level if settings else "L2"
        self.human_in_loop_min_level = settings.agents.human_in_loop_min_level if settings else "L3"
        self._quotas: dict[str, ActionQuota] = {}
        self._calls: dict[str, list[float]] = defaultdict(list)
        self._disabled_roles: set[str] = set()
        self.supervision_events: list[SupervisionEvent] = []

    # -- 1) 最小权限 / 角色熔断 ---------------------------------------------------------
    def assert_role_enabled(self, role: str) -> None:
        if role in self._disabled_roles:
            raise PermissionDeniedError(f"角色已被 Auditor 熔断: {role}", detail={"design_ref": "§6.4 第 5 项"})

    def disable_role(self, role: str, *, reason: str) -> None:
        self._disabled_roles.add(role)
        self.supervision_events.append(SupervisionEvent(kind="role_circuit_break", role=role, detail={"reason": reason}))
        logger.warning("角色熔断: %s（%s）", role, reason)

    def enable_role(self, role: str) -> None:
        self._disabled_roles.discard(role)

    def disabled_roles(self) -> list[str]:
        return sorted(self._disabled_roles)

    # -- 2) 动作白名单与配额 -------------------------------------------------------------
    def assert_high_risk_allowed(self, *, role: str | None, tool: str, context: ToolContext | None = None) -> None:
        allowed = HIGH_RISK_ROLE_WHITELIST.get(RiskLevel.HIGH_RISK.value, ())
        if role not in allowed:
            self.record_supervision("unauthorized_high_risk_attempt", role or "unknown", {"tool": tool})
            raise PermissionDeniedError(
                f"高危工具 {tool} 仅允许 {allowed} 调用（当前角色 {role}）",
                detail={"design_ref": "§6.4 第 2 项", "tool": tool},
            )
        self._consume_quota(f"{role}:high_risk", self.quota_for(role or "unknown").high_risk_limit_per_min, "高危动作")

    def assert_role_action_quota(self, role: str) -> None:
        self._consume_quota(role, self.quota_for(role).limit_per_min, "角色动作")

    def _consume_quota(self, bucket: str, limit: int, label: str) -> None:
        now = time.monotonic()
        window = [t for t in self._calls[bucket] if now - t < 60.0]
        if len(window) >= limit:
            self._calls[bucket] = window
            raise QuotaExceededError(f"{label}超过每分钟配额 {limit}（bucket={bucket}）")
        window.append(now)
        self._calls[bucket] = window

    def quota_for(self, role: str) -> ActionQuota:
        if role not in self._quotas:
            self._quotas[role] = ActionQuota(role=role)
        return self._quotas[role]

    def set_quota(self, role: str, *, limit_per_min: int | None = None, high_risk_limit_per_min: int | None = None) -> ActionQuota:
        quota = self.quota_for(role)
        if limit_per_min is not None:
            quota.limit_per_min = limit_per_min
        if high_risk_limit_per_min is not None:
            quota.high_risk_limit_per_min = high_risk_limit_per_min
        return quota

    # -- 3) 双签 -------------------------------------------------------------------------
    def dual_sign_policy(self, level: ActionLevel | str) -> DualSignPolicy:
        value = ActionLevel(level) if isinstance(level, str) else level
        return DEFAULT_DUAL_SIGN.get(value, DualSignPolicy(level=value))

    def requires_human(self, level: ActionLevel | str) -> bool:
        value = level.value if isinstance(level, ActionLevel) else str(level)
        order = [a.value for a in ActionLevel]
        return order.index(value) >= order.index(self.human_in_loop_min_level)

    def check_dual_sign(self, level: ActionLevel | str, *, machine_signatures: Iterable[str], human_signatures: Iterable[str]) -> bool:
        order = [a.value for a in ActionLevel]
        level_value = level.value if isinstance(level, ActionLevel) else str(level)
        if order.index(level_value) < order.index(self.dual_sign_min_level):
            return True  # 低于双签门槛
        return self.dual_sign_policy(level_value).is_satisfied(machine_signatures, human_signatures)

    # -- 4) 提示注入与污点 ----------------------------------------------------------------
    @staticmethod
    def detect_prompt_injection(text: str) -> list[str]:
        return [p.pattern for p in INJECTION_PATTERNS if p.search(text or "")]

    def assert_no_injection(self, text: str, *, source: str = "input") -> None:
        hits = self.detect_prompt_injection(text)
        if hits:
            self.record_supervision("prompt_injection", source, {"pattern_count": len(hits)})
            raise PromptInjectionError(f"检测到提示注入特征（来源 {source}，命中 {len(hits)} 条）", detail={"design_ref": "§6.4 第 4 项"})

    @staticmethod
    def fence(text: str) -> str:
        """untrusted 内容加隔离围栏（§6.3 工具输出污点标记）。"""

        return fence_untrusted(text)

    # -- 沙箱与破坏性 Payload -------------------------------------------------------------
    def assert_sandbox_allowed(self, spec: McpToolSpec) -> None:
        if spec.sandbox_required and self.sandbox_backend == "none":
            logger.debug("工具 %s 要求沙箱，但当前 sandbox_backend=none（框架阶段仅允许 dry-run）", spec.name)

    def scan_payload_for_destructive(self, payload: Any) -> None:
        """扫描工具参数中的破坏性 Payload（§6.3：PoC 沙箱内严禁破坏性语句）。"""

        if not self.forbid_destructive:
            return
        upper = _stringify(payload).upper()
        for pattern in self.destructive_patterns:
            if pattern.upper() in upper:
                self.record_supervision("destructive_payload", "tool_args", {"pattern": pattern.strip()})
                raise ToolError("检测到破坏性 Payload，已阻断执行", detail={"design_ref": "§6.3", "pattern": pattern.strip()})

    # -- 5) 实时监督 ----------------------------------------------------------------------
    def record_supervision(self, kind: str, role: str, detail: dict[str, Any]) -> SupervisionEvent:
        event = SupervisionEvent(kind=kind, role=role, detail=detail)
        self.supervision_events.append(event)
        if len(self.supervision_events) > 5000:
            del self.supervision_events[:1000]
        logger.warning("护栏告警 kind=%s role=%s detail=%s", kind, role, detail)
        return event

    def supervise_pii_query(self, *, role: str, purpose_tag: str | None, entity_types: Iterable[str]) -> None:
        """PII 越权查询监督（§5.9 目的限定查询）。"""

        if not purpose_tag:
            self.record_supervision("pii_over_query", role, {"entity_types": list(entity_types)})
            raise PermissionDeniedError("PII 查询缺少目的标签（purpose_tag），已拒绝并审计", detail={"design_ref": "§5.9"})

    def supervise_scan_frequency(self, *, role: str, targets_per_min: int, limit: int = 5000) -> None:
        """异常高频扫描监督（§6.4 第 5 项）。"""

        if targets_per_min > limit:
            self.record_supervision("high_frequency_scan", role, {"targets_per_min": targets_per_min, "limit": limit})
            self.disable_role(role, reason=f"异常高频扫描 {targets_per_min}/min > {limit}")

    def stats(self) -> dict[str, Any]:
        kinds = {e.kind for e in self.supervision_events}
        return {
            "disabled_roles": self.disabled_roles(),
            "supervision_events": len(self.supervision_events),
            "by_kind": {k: sum(1 for e in self.supervision_events if e.kind == k) for k in sorted(kinds)},
            "sandbox_backend": self.sandbox_backend,
            "forbid_destructive_payload": self.forbid_destructive,
            "dual_sign_min_level": self.dual_sign_min_level,
            "human_in_loop_min_level": self.human_in_loop_min_level,
        }

    # -- 6) 供应链 -------------------------------------------------------------------------
    def verify_supply_chain(self, artifact: str, *, expected_digest: str | None = None) -> dict[str, Any]:
        """模型权重与工具镜像签名校验、SBOM 留存（占位）。

        TODO(§6.4 第 6 项 / §9): 接 cosign/sigstore 签名校验与 SBOM（SPDX/CycloneDX）留存。
        """

        return {"artifact": artifact, "status": "not_implemented", "expected_digest": expected_digest, "design_ref": "§6.4 第 6 项"}


def _stringify(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        return " ".join(_stringify(v) for v in payload.values())
    if isinstance(payload, (list, tuple)):
        return " ".join(_stringify(v) for v in payload)
    return str(payload)