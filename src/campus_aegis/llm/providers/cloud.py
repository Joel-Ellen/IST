"""云端备用模型（设计方案 §5.7.3；仅 D3 混合云，出校内容必须先经脱敏网关）。

真实讯飞星火 MaaS v2 chat/completions 客户端（httpx，2026-11-17 真实模型实测通过）：
- 端点与凭据：``llm.cloud_base_url``（默认 https://maas-api.cn-huabei-1.xf-yun.com/v2）/
  ``llm.cloud_api_key``（SecretStr，env 注入）；``Authorization: Bearer <APIKey>``；
- 请求体按 MaaS v2 契约：``max_completion_tokens``（``max_tokens`` 已废弃）、
  **不传 ``temperature``**（服务端固定值 1，文档建议不显式传入）、
  ``thinking``（``llm.cloud_thinking``，默认 disabled——结构化轻任务不烧推理 token；
  enabled 时模型先产出 ``reasoning_content`` 再产出 ``content``）；
- **不支持 ``response_format``**：MaaS v2 无 json_object 模式，结构化约束由
  提供方把 schema 追加进 prompt + 返回内容严格 JSON 解析双保险（§5.7.3 输出约束）；
- D4 气隙模式禁止出域调用（PermissionDeniedError，§4.5）；
- **默认不信任环境/系统代理**（trust_env=False，与南向 HTTP 基类同一策略），
  需要代理的部署显式配置 ``llm.cloud_proxy``；
- 出校内容脱敏由网关在调用前完成（§5.9 脱敏网关），本提供方不重复脱敏也不绕过；
- 连接错误/429/5xx 指数退避重试（``llm.cloud_max_retries``，其余 4xx 不重试）。

注意：真实模型服务的可用性由 ``verify_connection()`` 显式探测（一次最小补全，
~数十 token），``health()`` 不做网络调用（健康探针不得依赖外部 API 计费与延迟）。
"""

from __future__ import annotations

import json
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import AdapterError, ConfigurationError, LlmGatewayError, PermissionDeniedError
from campus_aegis.core.logging import get_logger
from campus_aegis.llm.providers.base import LlmProvider, ProviderCapability

logger = get_logger(__name__)

#: 429 以外的 4xx 不重试（模型不存在/鉴权失败重试无意义）
_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}


class CloudProvider(LlmProvider):
    """OpenAI 兼容云端模型（讯飞星火 / 其他兼容端点）。"""

    name = "cloud"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.model = settings.llm.model_cloud
        self._client = None
        self._verified = False
        self._stats = {"requests": 0, "retries": 0, "failures": 0}

    # -- 配置与客户端 ------------------------------------------------------------------
    def _config(self) -> dict[str, Any]:
        cfg = self.settings.llm
        if not cfg.model_cloud:
            raise ConfigurationError("llm.model_cloud 未配置（云端模型名，如 spark-x2.6-4b）")
        if not cfg.cloud_api_key:
            raise ConfigurationError(
                "llm.cloud_api_key 未配置：请经环境变量 AEGIS__LLM__CLOUD_API_KEY 注入（不得写入仓库文件）"
            )
        return cfg

    def _get_client(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(
                timeout=self.settings.llm.timeout_s,
                trust_env=False,  # 凭据不得经环境/系统代理外泄（§5.9）
                headers={"Authorization": f"Bearer {self.settings.llm.cloud_api_key.get_secret_value()}"},
                proxy=str(self.settings.llm.cloud_proxy) if self.settings.llm.cloud_proxy else None,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    # -- 调用 -------------------------------------------------------------------------
    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None, temperature: float = 0.1, purpose: str = "generic") -> dict[str, Any]:
        if self.settings.is_airgapped():
            raise PermissionDeniedError("D4 气隙模式禁止任何出域调用", detail={"design_ref": "§4.5 D4"})
        cfg = self._config()
        client = self._get_client()
        base = cfg.cloud_base_url.rstrip("/")
        content = prompt
        if schema is not None:
            # MaaS v2 不支持 response_format：把 schema 追加进 prompt 作为输出约束（§5.7.3）
            content = (
                f"{prompt}\n\n【输出要求】请仅输出一个符合以下 JSON Schema 的 JSON 对象，"
                f"不要输出任何解释或其他文本：\n{json.dumps(schema, ensure_ascii=False)}"
            )
        payload: dict[str, Any] = {
            "model": cfg.model_cloud,
            "messages": [{"role": "user", "content": content}],
            "max_completion_tokens": cfg.guardrails.max_output_tokens,
        }
        # temperature 服务端固定值 1，按文档建议不显式传入；thinking 默认 disabled
        if cfg.cloud_thinking != "auto":
            payload["thinking"] = {"type": cfg.cloud_thinking}
        retries = int(cfg.cloud_max_retries)
        last_error: Exception | None = None
        for attempt in range(retries + 1):
            self._stats["requests"] += 1
            try:
                response = client.post(f"{base}/chat/completions", json=payload)
                if response.status_code == 200:
                    return self._parse_output(response.json(), schema)
                if response.status_code in _RETRYABLE_STATUS and attempt < retries:
                    last_error = AdapterError(f"云端模型 HTTP {response.status_code}（重试 {attempt + 1}/{retries}）")
                else:
                    raise LlmGatewayError(
                        f"云端模型 HTTP {response.status_code}: {response.text[:300]}",
                        detail={"provider": self.name, "model": cfg.model_cloud},
                    )
            except LlmGatewayError:
                raise
            except PermissionDeniedError:
                raise
            except ConfigurationError:
                raise
            except Exception as exc:  # 连接错误/超时/响应解析失败
                if attempt >= retries:
                    self._stats["failures"] += 1
                    raise LlmGatewayError(
                        f"云端模型调用失败（{type(exc).__name__}: {exc}）",
                        detail={"provider": self.name, "model": cfg.model_cloud},
                    ) from exc
                last_error = exc
            if attempt < retries:
                self._stats["retries"] += 1
                import time

                delay = min(2.0**attempt, 8.0)
                logger.warning("云端模型重试等待 %.1fs: %s", delay, last_error)
                time.sleep(delay)
        self._stats["failures"] += 1
        raise LlmGatewayError(f"云端模型在 {retries} 次重试后仍失败", detail={"provider": self.name})

    @staticmethod
    def _parse_output(data: Any, schema: dict[str, Any] | None) -> dict[str, Any]:
        """解析 chat/completions 响应：choices[0].message.content 必须是合法 JSON 对象。"""

        if not isinstance(data, dict):
            raise LlmGatewayError("云端模型响应不是 JSON 对象")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LlmGatewayError("云端模型响应缺少 choices")
        message = choices[0].get("message", {}) or {}
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            # 深度思考模式：token 预算全花在 reasoning_content 上而没有最终内容
            if message.get("reasoning_content"):
                raise LlmGatewayError(
                    "云端模型仅产生推理内容而无最终输出：请调大 max_output_tokens 或将 llm.cloud_thinking 设为 disabled"
                )
            raise LlmGatewayError("云端模型返回空内容")
        text = content.strip()
        # 兼容模型习惯性包裹 Markdown 代码围栏（```json ... ```）；只剥离围栏，不做宽松猜测
        if text.startswith("```"):
            first_newline = text.find("\n")
            if first_newline != -1:
                text = text[first_newline + 1:]
            if text.rstrip().endswith("```"):
                text = text.rstrip()[:-3]
            text = text.strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LlmGatewayError("云端模型返回内容不是合法 JSON（structured output 契约被破坏）") from exc
        if not isinstance(parsed, dict):
            raise LlmGatewayError("云端模型返回 JSON 不是对象")
        return parsed

    # -- 探测与状态 --------------------------------------------------------------------
    def verify_connection(self) -> dict[str, Any]:
        """显式连接探测（CLI/doctor 使用）：一次最小补全（约数十 token，thinking 关闭）。

        返回 {"reachable": bool, "model": ..., "latency_ms": ...}；失败抛 `LlmGatewayError`。
        MaaS v2 无模型清单端点，最小补全同时验证鉴权、模型 ID 与响应解析。
        """

        if self.settings.is_airgapped():
            raise PermissionDeniedError("D4 气隙模式禁止任何出域调用", detail={"design_ref": "§4.5 D4"})
        cfg = self._config()
        client = self._get_client()
        import time

        started = time.perf_counter()
        try:
            response = client.post(
                f"{cfg.cloud_base_url.rstrip('/')}/chat/completions",
                json={
                    "model": cfg.model_cloud,
                    "messages": [{"role": "user", "content": "回复 ok"}],
                    "max_completion_tokens": 16,
                    "thinking": {"type": "disabled"},
                },
            )
        except Exception as exc:
            raise LlmGatewayError(f"云端模型探测失败（{type(exc).__name__}: {exc}）", detail={"provider": self.name}) from exc
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        if response.status_code != 200:
            raise LlmGatewayError(
                f"云端模型探测 HTTP {response.status_code}: {response.text[:200]}",
                detail={"provider": self.name},
            )
        self._verified = True
        return {"reachable": True, "model": self.settings.llm.model_cloud, "latency_ms": latency_ms}

    def capability(self) -> ProviderCapability:
        return ProviderCapability(
            name=self.name,
            model=self.settings.llm.model_cloud,
            supports_json_schema=True,
            local=False,  # D3/D4 出校管控
            max_output_tokens=self.settings.llm.guardrails.max_output_tokens,
        )

    def health(self) -> dict[str, Any]:
        """本地健康摘要（不发起网络调用：健康探针不得依赖外部 API 计费与延迟）。"""

        configured = bool(self.settings.llm.model_cloud and self.settings.llm.cloud_api_key)
        return {
            "provider": self.name,
            "status": "configured" if configured else "unconfigured",
            "model": self.settings.llm.model_cloud,
            "verified": self._verified,
            "airgapped": self.settings.is_airgapped(),
            "stats": dict(self._stats),
        }
