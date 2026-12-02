"""PEP 抽象（设计方案 §5.8.2：接入网层 / 数据中心与主机层 / 应用会话层）。"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import Field

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

logger = logging.getLogger(__name__)


class PepAction(AegisModel):
    """PEP 动作。"""

    action_id: str
    tool: str
    target: str
    params: dict[str, Any] = Field(default_factory=dict)
    budget_ms: int | None = None
    trace_id: str | None = None
    approval_id: str | None = None


class PepResult(AegisModel):
    """PEP 执行回执（800ms 级，§5.8.2）。"""

    action_id: str
    pep: str
    status: Literal["applied", "failed", "simulated", "not_implemented", "rolled_back"] = "applied"
    latency_ms: float | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    ts: str = Field(default_factory=lambda: utcnow().isoformat())
    rollback_available: bool = False


class PepExecutor(ABC):
    """PEP 执行器接口。

    ``stub=True`` 返回模拟回执（联调/演练）；``stub=False`` 使用真实 HTTP 客户端
    （端点/凭据来自 ``settings.zerotrust.pep``，缺失时构造期抛 ``ConfigurationError``）。
    真实客户端失败**返回 failed 回执**而非抛出（快路径按动作失败处理并进入验证/回滚）。
    """

    name: str = "pep"
    layer: str = "abstract"  # access_network / datacenter_host / application_session
    design_ref: str = "§5.8.2"
    default_budget_ms: int = 1000

    def __init__(self, *, stub: bool = True, settings: Any = None) -> None:
        self.stub = stub
        self.settings = settings
        self.config = settings.zerotrust.pep if settings is not None else None

    @abstractmethod
    def enforce(self, action: PepAction) -> PepResult: ...

    @abstractmethod
    def rollback(self, action: PepAction) -> PepResult: ...

    def verify(self, action: PepAction, *, expect: str = "denied") -> PepResult:
        """处置验证入口（真实客户端通过只读探测确认生效；未实现时明确报错）。"""

        raise NotImplementedCapabilityError(f"{self.name}.verify", self.design_ref)

    # -- 真实客户端工具 ---------------------------------------------------------------
    def _require_config(self, *fields: str) -> None:
        from campus_aegis.core.errors import ConfigurationError

        if self.config is None:
            raise ConfigurationError(f"{self.name} 真实模式需要 zerotrust.pep 配置")
        missing = [field for field in fields if not getattr(self.config, field, None)]
        if missing:
            raise ConfigurationError(f"{self.name} 真实模式缺少配置: {', '.join('zerotrust.pep.' + field for field in missing)}")

    def _client(self, *, auth: Any = None, headers: dict[str, str] | None = None):
        import httpx

        cfg = self.config
        verify: Any = cfg.verify_tls if cfg else True
        if cfg is not None and cfg.ca_cert:
            verify = cfg.ca_cert
        kwargs: dict[str, Any] = {
            "timeout": cfg.timeout_s if cfg else 1.0,
            "verify": verify,
            "trust_env": False,  # 安全设备调用不得经隐式代理
        }
        if auth is not None:
            kwargs["auth"] = auth
        if headers:
            kwargs["headers"] = headers
        return httpx.Client(**kwargs)

    def _failed(self, action: PepAction, started: float, error: str, **detail: Any) -> PepResult:
        logger.warning("%s 真实执行失败 target=%s err=%s", self.name, action.target, error)
        return PepResult(
            action_id=action.action_id, pep=self.name, status="failed",
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            detail={"error": error, **detail}, rollback_available=True,
        )

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "layer": self.layer, "design_ref": self.design_ref, "stub": self.stub, "budget_ms": self.default_budget_ms}