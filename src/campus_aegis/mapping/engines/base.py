"""探测引擎抽象（设计方案 §5.2.1 三级流水线）。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from enum import Enum
from typing import Any

from campus_aegis.core.constants import ScanProfile
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.plugin import Registry
from campus_aegis.models.base import AegisModel


class ProbeStage(str, Enum):
    """三级流水线阶段。"""

    CENSUS = "census"  # 普查层：ZMap
    PORT_SERVICE = "port_service"  # 端口服务层：Masscan/Naabu/Nmap
    FINGERPRINT = "fingerprint"  # 指纹层：fingerprintx/nerva/ObserverWard


class ProbeResult(AegisModel):
    """探测结果（统一结构，供 `ingestion.adapters.s11_active_scan_results` 复用）。"""

    engine: str
    stage: ProbeStage
    target_ip: str
    port: int | None = None
    protocol: str = "tcp"
    alive: bool = False
    product: str | None = None
    version: str | None = None
    cpe: str | None = None
    banner: str | None = None
    http: dict[str, Any] = {}
    tls: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    profile: ScanProfile = ScanProfile.L2_NORMAL
    task_id: str | None = None
    duration_ms: float | None = None


class ProbeEngine(ABC):
    """探测引擎接口。

    真实实现需：以子进程/客户端方式调用引擎、限速（遵循 `max_pps`）、解析 JSON Stream、
    出口受控（沙箱）、失败重试与熔断。框架阶段 `run()` 抛 `NotImplementedCapabilityError`。
    """

    name: str = "engine"
    stage: ProbeStage = ProbeStage.CENSUS
    binary: str | None = None
    design_ref: str = "§5.2.1"

    def __init__(self, *, max_pps: int | None = None, timeout_s: float = 30.0) -> None:
        self.max_pps = max_pps
        self.timeout_s = timeout_s

    @abstractmethod
    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        """构造命令行（可单测；不含实际执行）。"""

    def run(self, targets: Iterable[str], *, profile: ScanProfile = ScanProfile.L2_NORMAL, task_id: str | None = None) -> list[ProbeResult]:
        raise NotImplementedCapabilityError(f"{self.name}.run", self.design_ref)

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "stage": self.stage.value, "binary": self.binary, "design_ref": self.design_ref}


ENGINES: Registry[type[ProbeEngine]] = Registry("probe_engine")