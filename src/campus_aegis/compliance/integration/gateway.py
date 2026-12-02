"""北向/南向集成网关（设计方案 §4.6：API 网关 + 适配器插件，每适配器含健康检查与熔断）。"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import AdapterError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import emit as emit_metric
from campus_aegis.ingestion.base import CircuitBreaker

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class IntegrationAdapter(ABC):
    """外部系统适配器（Keycloak/CAS、NetBox、ITSM/OA、短信网关、既有态势感知、视频平台、动环、计费）。"""

    name: str = "adapter"
    system: str = ""
    design_ref: str = "§4.6"

    def __init__(self) -> None:
        self.breaker = CircuitBreaker()
        self.calls = 0
        self.failures = 0
        self.latency_ms_total = 0.0

    @abstractmethod
    def health_check(self) -> dict[str, Any]: ...

    @abstractmethod
    def invoke(self, operation: str, params: dict[str, Any]) -> dict[str, Any]: ...

    def call(self, operation: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """带熔断与打点的调用（M15）。"""

        self.breaker.guard()
        started = time.perf_counter()
        self.calls += 1
        try:
            result = self.invoke(operation, params or {})
        except Exception as exc:  # noqa: BLE001
            self.failures += 1
            self.breaker.record_failure()
            emit_metric("m15.integration_call", 0.0, labels={"adapter": self.name, "op": operation})
            raise AdapterError(f"集成调用失败: {self.name}.{operation} ({exc})") from exc
        self.breaker.record_success()
        latency = (time.perf_counter() - started) * 1000
        self.latency_ms_total += latency
        emit_metric("m15.integration_latency_ms", latency, unit="ms", labels={"adapter": self.name, "op": operation})
        emit_metric("m15.integration_call", 1.0, labels={"adapter": self.name, "op": operation})
        return result

    def success_rate(self) -> float:
        return round((self.calls - self.failures) / self.calls, 4) if self.calls else 1.0


class StubAdapter(IntegrationAdapter):
    """通用桩适配器（框架阶段：健康检查返回 unknown，调用返回 not_implemented）。"""

    def __init__(self, name: str, system: str) -> None:
        super().__init__()
        self.name = name
        self.system = system

    def health_check(self) -> dict[str, Any]:
        return {"adapter": self.name, "system": self.system, "status": "not_configured", "design_ref": self.design_ref}

    def invoke(self, operation: str, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "adapter": self.name,
            "operation": operation,
            "status": "not_implemented",
            "params": params,
            "design_ref": self.design_ref,
        }


class IntegrationGateway:
    """适配器注册与健康汇总（保障 M15 接口成功率）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        names = list(settings.integration.adapters) if settings else ["netbox", "itsm_oa"]
        self.adapters: dict[str, IntegrationAdapter] = {name: StubAdapter(name, name) for name in names}
        self.retry_max = settings.integration.retry_max if settings else 3

    def register(self, adapter: IntegrationAdapter, *, override: bool = True) -> IntegrationAdapter:
        if adapter.name in self.adapters and not override:
            raise ValueError(f"适配器已存在: {adapter.name}")
        self.adapters[adapter.name] = adapter
        return adapter

    def get(self, name: str) -> IntegrationAdapter:
        if name not in self.adapters:
            raise AdapterError(f"未注册的集成适配器: {name}", detail={"known": sorted(self.adapters)})
        return self.adapters[name]

    def call(self, name: str, operation: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """带重试的调用（指数退避 ≤retry_max）。"""

        adapter = self.get(name)
        last_error: Exception | None = None
        for attempt in range(self.retry_max + 1):
            try:
                return adapter.call(operation, params)
            except AdapterError as exc:
                last_error = exc
                if attempt < self.retry_max:
                    time.sleep(0.05 * (2**attempt))
        raise AdapterError(f"集成调用重试耗尽: {name}.{operation}", detail={"error": str(last_error)})

    def health(self) -> dict[str, Any]:
        return {
            "adapters": {name: adapter.health_check() for name, adapter in sorted(self.adapters.items())},
            "success_rate": {name: adapter.success_rate() for name, adapter in sorted(self.adapters.items())},
            "target": 0.9985,
        }