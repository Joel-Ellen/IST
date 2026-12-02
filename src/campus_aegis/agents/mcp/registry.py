"""MCP 工具注册表与调用编排（设计方案 §6.3 / §6.4）。

职责：
  1) 统一注册全平台能力（schema、权限标签、风险等级、速率配额）；
  2) 调用前校验：角色白名单、动作配额、破坏性 Payload 拦截、沙箱要求；
  3) 调用后：污点标记传播、全参数审计留痕（immudb）、时延打点（M10/M15）。
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from campus_aegis.agents.mcp.spec import McpToolSpec, RiskLevel, ToolCallResult, ToolContext
from campus_aegis.agents.mcp.tools.catalog import TOOL_SPECS
from campus_aegis.agents.mcp.tools.handlers import Handler, bind_handlers
from campus_aegis.core.errors import PermissionDeniedError, QuotaExceededError, ToolNotRegisteredError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import emit as emit_metric

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class McpToolRegistry:
    """工具注册表。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self._specs: dict[str, McpToolSpec] = {}
        self._handlers: dict[str, Handler] = {}
        self._quota: dict[str, list[float]] = {}

    # -- 注册 -------------------------------------------------------------------------
    def register(self, spec: McpToolSpec, handler: Handler | None = None, *, override: bool = False) -> McpToolSpec:
        if spec.name in self._specs and not override:
            raise ValueError(f"MCP 工具重复注册: {spec.name}")
        if handler is not None:
            spec.implemented = True
            spec.handler_path = getattr(handler, "__module__", "") + "." + getattr(handler, "__name__", "")
        self._specs[spec.name] = spec
        if handler is not None:
            self._handlers[spec.name] = handler
        return spec

    def register_many(self, specs: Iterable[McpToolSpec], handlers: dict[str, Handler] | None = None) -> int:
        handlers = handlers or {}
        count = 0
        for spec in specs:
            self.register(spec, handlers.get(spec.name), override=True)
            count += 1
        return count

    # -- 查询 -------------------------------------------------------------------------
    def spec(self, name: str) -> McpToolSpec:
        try:
            return self._specs[name]
        except KeyError as exc:
            raise ToolNotRegisteredError(name) from exc

    def has(self, name: str) -> bool:
        return name in self._specs

    def names(self) -> list[str]:
        return sorted(self._specs)

    def count(self) -> int:
        return len(self._specs)

    def by_domain(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for spec in self._specs.values():
            out.setdefault(spec.domain, []).append(spec.name)
        return {k: sorted(v) for k, v in sorted(out.items())}

    def by_risk(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for spec in self._specs.values():
            out.setdefault(spec.risk_level.value, []).append(spec.name)
        return {k: sorted(v) for k, v in sorted(out.items())}

    def implemented(self) -> list[str]:
        return sorted(name for name, spec in self._specs.items() if spec.implemented or name in self._handlers)

    def describe(self) -> list[dict[str, Any]]:
        """工具清单（供 `aegis tools list` 与 API）。"""

        return [
            {
                "name": spec.name,
                "title": spec.title,
                "domain": spec.domain,
                "risk_level": spec.risk_level.value,
                "allowed_roles": spec.allowed_roles or ["*"],
                "quota_per_min": spec.rate_quota_per_min,
                "sandbox_required": spec.sandbox_required,
                "implemented": spec.name in self._handlers or spec.implemented,
                "design_ref": spec.design_ref,
            }
            for spec in sorted(self._specs.values(), key=lambda s: s.name)
        ]

    def mcp_manifest(self, *, server_name: str = "campus-aegis-mcp", version: str = "0.1.0") -> dict[str, Any]:
        """MCP `tools/list` 响应体（§6.3 参考 HexStrike AI MCP 范式）。"""

        return {
            "server": {"name": server_name, "version": version},
            "tools": [
                {"name": spec.name, "description": spec.description, "inputSchema": spec.input_schema}
                for spec in sorted(self._specs.values(), key=lambda s: s.name)
            ],
        }

    # -- 调用 -------------------------------------------------------------------------
    def authorize(self, name: str, context: ToolContext) -> None:
        """权限与配额校验（§6.4：最小权限 + 动作白名单与配额）。"""

        spec = self.spec(name)
        if not spec.allows_role(context.role):
            raise PermissionDeniedError(
                f"角色 {context.role} 无权调用工具 {name}",
                detail={"allowed_roles": spec.allowed_roles or ["*"], "risk_level": spec.risk_level.value},
            )
        if spec.risk_level == RiskLevel.HIGH_RISK and self.container is not None:
            guardrails = self.container.get("guardrails")
            guardrails.assert_high_risk_allowed(role=context.role, tool=name, context=context)
        self._check_quota(spec)
        if self.container is not None and spec.sandbox_required:
            self.container.get("guardrails").assert_sandbox_allowed(spec)

    def _check_quota(self, spec: McpToolSpec) -> None:
        now = time.monotonic()
        window = [t for t in self._quota.get(spec.name, []) if now - t < 60.0]
        if len(window) >= spec.rate_quota_per_min:
            self._quota[spec.name] = window
            raise QuotaExceededError(f"工具 {spec.name} 超过每分钟配额 {spec.rate_quota_per_min}")
        window.append(now)
        self._quota[spec.name] = window

    def call(self, name: str, args: dict[str, Any] | None = None, context: ToolContext | None = None) -> ToolCallResult:
        """执行工具调用（含审计与打点）。"""

        spec = self.spec(name)
        ctx = context or ToolContext()
        args = args or {}
        self.authorize(name, ctx)
        if self.container is not None:
            self.container.get("guardrails").scan_payload_for_destructive(args)
        handler = self._handlers.get(name)
        started = time.perf_counter()
        if handler is None:
            result = ToolCallResult(
                tool=name,
                status="not_implemented",
                output={"design_ref": spec.design_ref, "risk_level": spec.risk_level.value},
                error=f"工具尚未实现（设计方案 {spec.design_ref}）",
                idempotency_key=ctx.idempotency_key,
            )
        else:
            try:
                result = handler(self.container, args, ctx)
            except Exception as exc:  # noqa: BLE001 - 工具异常统一封装
                logger.exception("工具调用失败: %s", name)
                result = ToolCallResult(tool=name, status="failed", error=f"{type(exc).__name__}: {exc}", idempotency_key=ctx.idempotency_key)
        result.duration_ms = round((time.perf_counter() - started) * 1000, 3)
        result.idempotency_key = result.idempotency_key or ctx.idempotency_key
        if spec.untrusted_output:
            result.taint = "untrusted"
        self._audit(spec, args, ctx, result)
        emit_metric(
            "mcp.tool_call",
            result.duration_ms or 0.0,
            unit="ms",
            labels={"tool": name, "status": result.status, "risk": spec.risk_level.value, "role": ctx.role or "-"},
            trace_id=ctx.trace_id,
        )
        return result

    def simulate(self, name: str, args: dict[str, Any] | None = None, context: ToolContext | None = None) -> ToolCallResult:
        """dry-run：仅做权限/schema/配额校验并返回模拟结果（供契约预演与 CI）。"""

        spec = self.spec(name)
        ctx = context or ToolContext(dry_run=True)
        self.authorize(name, ctx)
        if self.container is not None:
            self.container.get("guardrails").scan_payload_for_destructive(args or {})
        handler = self._handlers.get(name)
        if handler is not None:
            try:
                result = handler(self.container, args or {}, ctx)
                result.simulated = False
                return result
            except Exception as exc:  # noqa: BLE001
                logger.debug("dry-run 执行失败（降级为模拟）: %s (%s)", name, exc)
        return ToolCallResult(
            tool=name,
            status="simulated",
            simulated=True,
            output={"args": args or {}, "risk_level": spec.risk_level.value, "design_ref": spec.design_ref},
            idempotency_key=ctx.idempotency_key,
        )

    def _audit(self, spec: McpToolSpec, args: dict[str, Any], ctx: ToolContext, result: ToolCallResult) -> None:
        """MCP 工具调用全参数留痕（§5.9 / §6.4）。"""

        if self.container is None:
            return
        try:
            audit = self.container.get("audit_chain")
            record = audit.append(
                category="tool_invocation",
                actor=ctx.role or "unknown",
                action=f"mcp:{spec.name}",
                target=ctx.task_id,
                params={"args": args, "risk_level": spec.risk_level.value, "status": result.status, "idempotency_key": ctx.idempotency_key},
                trace_id=ctx.trace_id,
                task_id=ctx.task_id,
            )
            result.audit_record_id = record.record_id
        except Exception as exc:  # noqa: BLE001 - 审计失败不得阻断调用，但需告警
            logger.error("工具审计写入失败: %s (%s)", spec.name, exc)


def build_tool_registry(container: ServiceContainer | None = None) -> McpToolRegistry:
    """构造注册表：加载工具目录并绑定已实现处理函数。"""

    registry = McpToolRegistry(container)
    registry.register_many(TOOL_SPECS.values(), bind_handlers())
    settings = container.settings if container is not None else None
    if settings is not None:
        logger.info(
            "MCP 工具注册表就绪: %d 个工具（已实现 %d，高危 %d）server=%s",
            registry.count(),
            len(registry.implemented()),
            len(registry.by_risk().get(RiskLevel.HIGH_RISK.value, [])),
            settings.mcp.server_name,
        )
    return registry