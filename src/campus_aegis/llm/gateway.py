"""模型网关（设计方案 §5.7.3）：统一护栏 + 限流 + 审计 + JSON Schema 强约束。

护栏链：提示注入检测 → Presidio PII 脱敏 → untrusted 围栏 → 提供方调用
→ 输出 Schema 校验 → Citation Verification → 限流与审计留痕。
硬约束：**LLM 不直接触发高危处置**，仅产出建议与草稿（`LlmSettings.may_trigger_high_risk_action=False`）。
"""

from __future__ import annotations

import json
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import LlmGatewayError, PromptInjectionError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.types import fence_untrusted
from campus_aegis.llm.providers.base import LlmProvider
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class LlmResponse(AegisModel):
    """网关响应（含护栏留痕）。"""

    provider: str
    purpose: str = "generic"
    output: dict[str, Any] = Field(default_factory=dict)
    raw_text: str | None = None
    masked_entities: list[str] = Field(default_factory=list)
    injection_hits: int = 0
    fenced: bool = False
    schema_valid: bool = True
    citations_verified: bool | None = None
    latency_ms: float = 0.0
    audit_record_id: str | None = None
    model: str | None = None


class LlmGateway:
    """模型网关。"""

    def __init__(self, settings: Settings, provider: LlmProvider, container: ServiceContainer | None = None) -> None:
        self.settings = settings
        self.provider = provider
        self.container = container
        self.guard = settings.llm.guardrails
        self._rate_window: deque[float] = deque()

    # -- 主入口 -----------------------------------------------------------------------
    def complete(
        self,
        prompt: str,
        *,
        schema: dict[str, Any] | None = None,
        purpose: str = "generic",
        untrusted: bool = False,
    ) -> dict[str, Any]:
        """文本 prompt 调用（返回结构化 dict）。"""

        response = self.call(prompt, schema=schema, purpose=purpose, untrusted=untrusted)
        return response.output

    def complete_json(
        self,
        payload: dict[str, Any],
        *,
        schema: dict[str, Any] | None = None,
        purpose: str = "generic",
        untrusted: bool = False,
    ) -> dict[str, Any]:
        """结构化 payload 调用（内部序列化为 prompt）。"""

        text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        return self.complete(text, schema=schema or payload.get("output_schema"), purpose=purpose, untrusted=untrusted)

    def call(
        self,
        prompt: str,
        *,
        schema: dict[str, Any] | None = None,
        purpose: str = "generic",
        untrusted: bool = False,
    ) -> LlmResponse:
        started = time.perf_counter()
        self._rate_limit()

        masked_prompt, entities = self._mask(prompt)
        injection_hits = self._check_injection(masked_prompt, purpose=purpose)
        fenced = untrusted
        final_prompt = fence_untrusted(masked_prompt) if fenced else masked_prompt

        try:
            output = self.provider.complete(
                final_prompt,
                schema=schema,
                temperature=self.settings.llm.temperature,
                purpose=purpose,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("模型调用失败 provider=%s purpose=%s err=%s", self.provider.name, purpose, exc)
            raise LlmGatewayError(f"模型调用失败: {exc}", detail={"provider": self.provider.name}) from exc

        schema_valid = self._validate_schema(output, schema) if schema else True
        citations_verified = self._verify_citations(output) if self.guard.citation_verification else None
        response = LlmResponse(
            provider=self.provider.name,
            purpose=purpose,
            output=output if isinstance(output, dict) else {"result": output},
            masked_entities=entities,
            injection_hits=injection_hits,
            fenced=fenced,
            schema_valid=schema_valid,
            citations_verified=citations_verified,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            model=self.provider.capability().model,
        )
        self._audit(response, prompt_digest=_digest(prompt))
        return response

    # -- 护栏 -------------------------------------------------------------------------
    def _mask(self, prompt: str) -> tuple[str, list[str]]:
        if not self.guard.pii_masking or self.container is None:
            return prompt, []
        masking = self.container.get("masking_gateway")
        return masking.mask_text(prompt)

    def _check_injection(self, text: str, *, purpose: str) -> int:
        if not self.guard.prompt_injection_detection or self.container is None:
            return 0
        guardrails = self.container.get("guardrails")
        hits = guardrails.detect_prompt_injection(text)
        if hits:
            guardrails.record_supervision("prompt_injection", f"llm:{purpose}", {"pattern_count": len(hits)})
            raise PromptInjectionError(f"模型网关拦截提示注入（purpose={purpose}）", detail={"patterns": len(hits)})
        return 0

    @staticmethod
    def _validate_schema(output: Any, schema: dict[str, Any]) -> bool:
        if not isinstance(output, dict):
            return False
        return all(key in output for key in schema)

    def _verify_citations(self, output: dict[str, Any]) -> bool:
        """Citation Verification：逐条核验引用（§5.7.2）。

        证据引用必须真实存在且摘录匹配；规则引用必须存在；外部日志/片段只做结构校验
        并在报告中标注 structural。核验报告写入审计（含摘要），便于事后追溯。
        """

        from campus_aegis.llm.safety.citation import CitationVerifier, citation_digest

        report = CitationVerifier(self.container).verify(output)
        if not report["verified"]:
            logger.warning("引用核验未通过: %s", report.get("reason"))
        if self.container is not None:
            try:
                self.container.get("audit_chain").append(
                    category="llm_call", actor="llm_gateway:citation_verifier",
                    action="citation_verification",
                    params={"verified": report["verified"], "reason": report.get("reason"),
                            "citations": len(report["citations"]), "report_digest": citation_digest(report)},
                    severity="info" if report["verified"] else "warning",
                )
            except Exception as exc:  # 审计失败不得改变核验结论
                logger.error("引用核验审计写入失败: %s", exc)
        return bool(report["verified"])

    def _rate_limit(self) -> None:
        now = time.monotonic()
        while self._rate_window and now - self._rate_window[0] > 60.0:
            self._rate_window.popleft()
        if len(self._rate_window) >= self.guard.rate_limit_rpm:
            raise LlmGatewayError(f"模型网关限流（{self.guard.rate_limit_rpm} rpm）")
        self._rate_window.append(now)

    def _audit(self, response: LlmResponse, *, prompt_digest: str) -> None:
        if self.container is None:
            return
        try:
            audit = self.container.get("audit_chain")
            record = audit.append(
                category="llm_call",
                actor=f"llm_gateway:{response.provider}",
                action=response.purpose,
                params={
                    "prompt_digest": prompt_digest,
                    "masked_entities": response.masked_entities,
                    "schema_valid": response.schema_valid,
                    "citations_verified": response.citations_verified,
                    "latency_ms": response.latency_ms,
                    "output_digest": _digest(json.dumps(response.output, ensure_ascii=False, sort_keys=True, default=str)),
                },
            )
            response.audit_record_id = record.record_id
        except Exception as exc:  # noqa: BLE001
            logger.error("LLM 调用审计失败: %s", exc)

    # -- 硬约束 -----------------------------------------------------------------------
    def assert_not_triggering_action(self, action_level: str) -> None:
        """LLM 不得直接触发高危处置（§5.7.3）。"""

        if self.settings.llm.may_trigger_high_risk_action:
            raise LlmGatewayError("配置违规：may_trigger_high_risk_action 必须为 False")
        if action_level in {"L2", "L3"}:
            raise LlmGatewayError(f"LLM 不得直接触发 {action_level} 级处置，仅可产出建议与草稿", detail={"design_ref": "§5.7.3"})

    def health(self) -> dict[str, Any]:
        return {**self.provider.health(), "guardrails": self.guard.model_dump(), "rate_window": len(self._rate_window)}


def _digest(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


def build_llm_gateway(settings: Settings, container: ServiceContainer | None = None) -> LlmGateway:
    """按配置构造模型网关。"""

    from campus_aegis.llm.providers.cloud import CloudProvider
    from campus_aegis.llm.providers.echo import EchoStubProvider
    from campus_aegis.llm.providers.edge import EdgeModelProvider
    from campus_aegis.llm.providers.vllm import VllmProvider

    providers = {
        "echo": lambda: EchoStubProvider(),
        "vllm": lambda: VllmProvider(settings),
        "edge": lambda: EdgeModelProvider(settings),
        "cloud": lambda: CloudProvider(settings),
    }
    factory = providers.get(settings.llm.provider)
    if factory is None:
        raise LlmGatewayError(f"未知模型提供方: {settings.llm.provider}")
    return LlmGateway(settings, factory(), container)