"""统一异常体系。

约定：所有平台内部异常继承 `CampusAegisError`；对外 API 由 `api.middleware` 统一转换为
HTTP 状态码并写入审计链（§5.9）。
"""

from __future__ import annotations


class CampusAegisError(Exception):
    """平台异常基类。"""

    http_status: int = 500
    code: str = "internal_error"

    def __init__(self, message: str, *, detail: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "detail": self.detail}


class ConfigurationError(CampusAegisError):
    """配置缺失或非法。"""

    http_status = 500
    code = "configuration_error"


class ValidationError(CampusAegisError):
    """输入契约校验失败（任务契约 / 剧本 / API 请求体）。"""

    http_status = 422
    code = "validation_error"


class NotFoundError(CampusAegisError):
    """资源不存在。"""

    http_status = 404
    code = "not_found"


class ConflictError(CampusAegisError):
    """The submitted version is stale or already finalized."""

    http_status = 409
    code = "conflict"


class AdapterError(CampusAegisError):
    """南向数据源适配器错误（§4.4 / §4.6）。"""

    http_status = 502
    code = "adapter_error"


class EventBusError(CampusAegisError):
    """事件总线错误（§4.2 L2）。"""

    http_status = 503
    code = "event_bus_error"


class CommandNoResponderError(EventBusError):
    """低延迟指令在超时窗口内没有响应者（§5.8.2 快路径下发）。"""

    http_status = 503
    code = "no_responders"


class MaskingError(CampusAegisError):
    """PII could not be processed safely; callers must not forward the original."""

    http_status = 503
    code = "masking_unavailable"


class GraphStoreError(CampusAegisError):
    """图存储错误（§5.2.3）。"""

    http_status = 503
    code = "graph_store_error"


class ToolError(CampusAegisError):
    """MCP 工具调用失败（§6.3）。"""

    http_status = 500
    code = "tool_error"


class ToolNotRegisteredError(ToolError):
    """工具未注册。"""

    http_status = 404
    code = "tool_not_registered"


class PermissionDeniedError(CampusAegisError):
    """最小权限 / ABAC 拒绝（§6.4）。"""

    http_status = 403
    code = "permission_denied"


class QuotaExceededError(PermissionDeniedError):
    """动作配额超限（§6.4）。"""

    http_status = 429
    code = "quota_exceeded"


class ApprovalRequiredError(CampusAegisError):
    """高危动作缺少审批令牌（§5.8.3）。"""

    http_status = 403
    code = "approval_required"


class PromptInjectionError(CampusAegisError):
    """提示注入检测命中（§5.7.3 / §6.4）。"""

    http_status = 400
    code = "prompt_injection_detected"


class TaintedInputError(CampusAegisError):
    """untrusted 污点内容越界使用（§6.3）。"""

    http_status = 400
    code = "tainted_input"


class LlmGatewayError(CampusAegisError):
    """模型网关错误（§5.7.3）。"""

    http_status = 502
    code = "llm_gateway_error"


class CitationVerificationError(CampusAegisError):
    """引用溯源校验失败：存在无出处断言（§5.7.2）。"""

    http_status = 422
    code = "citation_verification_failed"


class PlaybookError(CampusAegisError):
    """剧本加载或执行错误（附录 C）。"""

    http_status = 500
    code = "playbook_error"


class ResponseVerificationError(CampusAegisError):
    """处置验证失败，触发回滚（§5.8.3）。"""

    http_status = 500
    code = "response_verification_failed"


class AuditChainError(CampusAegisError):
    """审计链错误；一致性校验失败视为最高级告警（§5.9）。"""

    http_status = 500
    code = "audit_chain_error"


class NotImplementedCapabilityError(CampusAegisError):
    """框架阶段占位能力被调用。

    用于把设计文档中的 `TODO(§x.y)` 显式暴露为运行期错误，避免"静默返回假数据"。
    """

    http_status = 501
    code = "capability_not_implemented"

    def __init__(self, capability: str, design_ref: str) -> None:
        super().__init__(
            f"能力尚未实现: {capability}（设计方案 {design_ref}）",
            detail={"capability": capability, "design_ref": design_ref},
        )
        self.capability = capability
        self.design_ref = design_ref
