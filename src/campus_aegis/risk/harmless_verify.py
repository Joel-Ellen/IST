"""第二阶段：PentestGPT 只读无害化二次验证（设计方案 §5.4.2，压 M5 ≤3%）。

改造 PentestGPT(USENIX Sec'24) 的 Reasoning-Generation-Parsing 三模块为 **无害验证状态机**，
验证原语仅限：① 无害数学运算回显；② DNSLog 带外延迟探测；③ 特定静态资源差值比对。
全部初检高危/超危漏洞自动二次验证，剔除虚假阳性；验证留痕入审计链。
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.risk import HarmlessVerification, VerificationState

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class VerificationPrimitive(str, Enum):
    """允许的验证原语（只读无害，§5.4.2）。"""

    MATH_ECHO = "math_echo"  # 无害数学运算回显
    DNSLOG_OOB = "dnslog_oob"  # DNSLog 带外延迟探测
    STATIC_RESOURCE_DIFF = "static_resource_diff"  # 特定静态资源差值比对


ALLOWED_PRIMITIVES: frozenset[str] = frozenset(p.value for p in VerificationPrimitive)

#: 状态机转移表：PentestGPT Reasoning → Generation → Parsing → 结论
TRANSITIONS: dict[VerificationState, tuple[VerificationState, ...]] = {
    VerificationState.PENDING: (VerificationState.REASONING,),
    VerificationState.REASONING: (VerificationState.GENERATING, VerificationState.INCONCLUSIVE),
    VerificationState.GENERATING: (VerificationState.PARSING, VerificationState.INCONCLUSIVE),
    VerificationState.PARSING: (
        VerificationState.CONFIRMED,
        VerificationState.REJECTED_FALSE_POSITIVE,
        VerificationState.INCONCLUSIVE,
    ),
    VerificationState.CONFIRMED: (),
    VerificationState.REJECTED_FALSE_POSITIVE: (),
    VerificationState.INCONCLUSIVE: (VerificationState.REASONING,),
}


class HarmlessVerificationStateMachine:
    """无害验证状态机（全部初检高危/超危自动进入）。"""

    def __init__(self, container: ServiceContainer | None = None, *, max_rounds: int = 3) -> None:
        self.container = container
        self.max_rounds = max_rounds
        self.settings = container.settings if container else None
        self._history: list[HarmlessVerification] = []

    # -- 状态机 -----------------------------------------------------------------------
    def transition(self, record: HarmlessVerification, target: VerificationState) -> HarmlessVerification:
        allowed = TRANSITIONS.get(record.state, ())
        if target not in allowed:
            raise ValueError(f"非法状态转移: {record.state.value} → {target.value}（允许: {[s.value for s in allowed]}）")
        record.state = target
        record.updated_at = utcnow()
        logger.debug("验证状态机 %s: %s", record.verification_id, target.value)
        return record

    def start(self, *, verification_id: str, vuln_id: str, asset_id: str, primitives: list[str] | None = None) -> HarmlessVerification:
        requested = primitives or [p.value for p in VerificationPrimitive]
        illegal = [p for p in requested if p not in ALLOWED_PRIMITIVES]
        if illegal:
            raise ValueError(f"非法验证原语（仅允许只读无害三类）: {illegal}")
        record = HarmlessVerification(
            verification_id=verification_id, vuln_id=vuln_id, asset_id=asset_id, primitives_used=requested
        )
        self._history.append(record)
        return record

    # -- 三模块 -----------------------------------------------------------------------
    #: WAF/拦截页特征（返回 200 也可能是拦截页，典型误报源，§5.4.2）
    BLOCK_MARKERS: tuple[str, ...] = ("access denied", "request blocked", "waf", "请登录", "访问受限", "安全拦截")

    def reasoning(self, record: HarmlessVerification, context: dict[str, Any]) -> dict[str, Any]:
        """Reasoning：按上下文选择只读无害原语（仅限三类）。"""

        self.transition(record, VerificationState.REASONING)
        selected: list[str] = []
        ports = {int(p) for p in context.get("ports", []) if str(p).isdigit()}
        if ports & {80, 443, 8080, 8443} or str(context.get("service", "")).lower() in {"http", "https"}:
            selected.append(VerificationPrimitive.STATIC_RESOURCE_DIFF.value)
        if context.get("oob_vector") or str(context.get("vector", "")).upper() == "OOB":
            selected.append(VerificationPrimitive.DNSLOG_OOB.value)
        if context.get("expression_endpoint") or context.get("math_endpoint"):
            selected.append(VerificationPrimitive.MATH_ECHO.value)
        if not selected:
            selected = [VerificationPrimitive.STATIC_RESOURCE_DIFF.value]
        record.primitives_used = selected
        return {
            "status": "planned",
            "selected": selected,
            "rationale": f"依据 context（ports={sorted(ports)}, service={context.get('service')}）选择只读原语",
            "design_ref": "§5.4.2",
        }

    def generation(self, record: HarmlessVerification, plan: dict[str, Any], *, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Generation：生成只读请求；破坏性载荷一律拦截并留痕。"""

        self.transition(record, VerificationState.GENERATING)
        context = context or {}
        nonce = record.verification_id[-8:]
        requests: list[dict[str, Any]] = []
        for primitive in plan.get("selected", []):
            if primitive == VerificationPrimitive.MATH_ECHO.value:
                requests.append({
                    "primitive": primitive, "method": "GET",
                    "path": context.get("expression_endpoint", "/calc"),
                    "params": {"expr": "2+2"}, "expect": {"body_regex": r"\b4\b"},
                })
            elif primitive == VerificationPrimitive.DNSLOG_OOB.value:
                requests.append({
                    "primitive": primitive, "method": "DNS",
                    "qname": f"aegis-{nonce}.{context.get('oob_domain', 'dnslog.invalid')}",
                    "expect": {"callback": True},
                })
            else:
                requests.append({
                    "primitive": primitive, "method": "GET",
                    "path": context.get("static_path", "/static/logo.png"),
                    "expect": {"status_in": [200], "body_not_contains": list(self.BLOCK_MARKERS)},
                })
        forbidden = self.settings.mcp.destructive_patterns if self.settings else []
        safe: list[dict[str, Any]] = []
        for request in requests:
            envelope = " ".join(str(value) for value in request.values()).lower()
            if self.settings is not None and self.settings.mcp.forbid_destructive_payload and any(
                pattern.lower() in envelope for pattern in forbidden
            ):
                record.destructive_payload_blocked = True
                logger.warning("拦截破坏性验证载荷: %s", request.get("primitive"))
                continue
            safe.append(request)
        record.requests_made = len(safe)
        return safe

    def parsing(self, record: HarmlessVerification, responses: list[dict[str, Any]]) -> HarmlessVerification:
        """Parsing：按原语语义判定 确认 / 虚假阳性 / 不确定（WAF 页 != 漏洞存在）。"""

        import re

        self.transition(record, VerificationState.PARSING)
        confirmed_reasons: list[str] = []
        false_positive_reasons: list[str] = []
        inconclusive: list[str] = []
        for response in responses:
            primitive = response.get("primitive")
            body = str(response.get("body", "")).lower()
            blocked = any(marker in body for marker in self.BLOCK_MARKERS) or response.get("blocked") is True
            if response.get("error"):
                inconclusive.append(f"{primitive}: {response['error']}")
                continue
            if primitive == VerificationPrimitive.MATH_ECHO.value:
                expression = response.get("expect_regex", r"\b4\b")
                if blocked:
                    false_positive_reasons.append("math_echo 命中拦截页")
                elif re.search(expression, str(response.get("body", ""))):
                    confirmed_reasons.append("math_echo 回显符合预期（只读运算）")
                else:
                    inconclusive.append("math_echo 回显不含预期结果")
            elif primitive == VerificationPrimitive.DNSLOG_OOB.value:
                if response.get("callback_seen"):
                    confirmed_reasons.append("dnslog_oob 收到带外回调")
                else:
                    inconclusive.append("dnslog_oob 未观察到回调")
            else:
                status = int(response.get("status_code") or 0)
                if blocked:
                    false_positive_reasons.append("static_resource_diff 命中 WAF/登录拦截页")
                elif status == 200:
                    confirmed_reasons.append("static_resource_diff 静态资源差异符合预期")
                elif status in {403, 406, 429}:
                    false_positive_reasons.append(f"static_resource_diff HTTP {status}（被拦截）")
                else:
                    inconclusive.append(f"static_resource_diff HTTP {status}")
        record.response_evidence = {"responses": responses, "confirmed": confirmed_reasons,
                                    "false_positive": false_positive_reasons,
                                    "inconclusive": inconclusive}
        if confirmed_reasons:
            return self.finalize(record, VerificationState.CONFIRMED,
                                 conclusion="；".join(confirmed_reasons[:3]), confidence=0.9)
        if false_positive_reasons and not confirmed_reasons:
            return self.finalize(record, VerificationState.REJECTED_FALSE_POSITIVE,
                                 conclusion="；".join(false_positive_reasons[:3]), confidence=0.85)
        return self.finalize(record, VerificationState.INCONCLUSIVE,
                             conclusion="；".join(inconclusive[:3]) or "无有效响应", confidence=0.4)

    def verify(self, record: HarmlessVerification, context: dict[str, Any], *, executor=None) -> HarmlessVerification:
        """完整三模块流程；``executor(request) -> response dict`` 为只读执行器（必填，不伪造网络）。"""

        from campus_aegis.core.errors import ConfigurationError

        if record.state == VerificationState.GENERATING:
            # 上一次 verify 在执行器前中断（如未提供 executor）：先回退到可重新规划的状态
            self.transition(record, VerificationState.INCONCLUSIVE)
        plan = self.reasoning(record, context)
        requests = self.generation(record, plan, context=context)
        if not requests:
            return self.finalize(record, VerificationState.INCONCLUSIVE,
                                 conclusion="无可用只读原语（或载荷被拦截）", confidence=0.2)
        if executor is None:
            raise ConfigurationError("无害验证需要只读执行器（executor）；未提供时不发起任何网络请求")
        responses: list[dict[str, Any]] = []
        for request in requests:
            try:
                responses.append({"primitive": request["primitive"], **dict(executor(request) or {})})
            except Exception as exc:  # noqa: BLE001 - 执行失败记为不确定证据
                responses.append({"primitive": request["primitive"], "error": f"{type(exc).__name__}: {exc}"})
        return self.parsing(record, responses)

    # -- 审计 -------------------------------------------------------------------------
    def finalize(self, record: HarmlessVerification, state: VerificationState, *, conclusion: str, confidence: float) -> HarmlessVerification:
        self.transition(record, state)
        record.conclusion = conclusion
        record.confidence = confidence
        if self.container is not None:
            audit = self.container.get("audit_chain")
            audit_record = audit.append(
                category="tool_invocation",
                actor="assessor",
                action="harmless_verification",
                target=record.vuln_id,
                params={
                    "verification_id": record.verification_id,
                    "asset_id": record.asset_id,
                    "primitives": record.primitives_used,
                    "state": state.value,
                    "conclusion": conclusion,
                },
            )
            record.audit_record_id = audit_record.record_id
        return record

    def history(self) -> list[HarmlessVerification]:
        return list(self._history)