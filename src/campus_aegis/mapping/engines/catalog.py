"""探测引擎目录（设计方案 §5.2.1 / §9 采集探针选型）。

普查层：ZMap；端口服务层：Masscan / Naabu / Nmap；指纹层：fingerprintx / nerva / ObserverWard。
分布式 Worker 架构参考 Nemo_Go / ScopeSentry（见 `mapping.scheduler.MappingScheduler.plan_shards`）。
"""

from __future__ import annotations

from collections.abc import Iterable

from campus_aegis.core.constants import SCAN_PROFILE_MAX_PPS, ScanProfile
from campus_aegis.mapping.engines.base import ENGINES, ProbeEngine, ProbeStage


def _rate_args(profile: ScanProfile) -> list[str]:
    pps = SCAN_PROFILE_MAX_PPS.get(profile)
    return ["--rate", str(pps)] if pps else []


@ENGINES.decorator("zmap")
class ZMapEngine(ProbeEngine):
    name = "zmap"
    stage = ProbeStage.CENSUS
    binary = "zmap"
    design_ref = "§5.2.1 普查层"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["zmap", "-p", "443,80,22,23,502,554,8000", *_rate_args(profile), "--output-json", *[str(t) for t in targets]]


@ENGINES.decorator("masscan")
class MasscanEngine(ProbeEngine):
    name = "masscan"
    stage = ProbeStage.PORT_SERVICE
    binary = "masscan"
    design_ref = "§5.2.1 端口服务层"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["masscan", "-p1-1024", *_rate_args(profile), "--json", *[str(t) for t in targets]]


@ENGINES.decorator("naabu")
class NaabuEngine(ProbeEngine):
    name = "naabu"
    stage = ProbeStage.PORT_SERVICE
    binary = "naabu"
    design_ref = "§5.2.1 端口服务层（JSON Stream 供 s11 适配器）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        rate = SCAN_PROFILE_MAX_PPS.get(profile)
        args = ["naabu", "-json", "-top-ports", "1000"]
        if rate:
            args += ["-rate", str(rate)]
        return args + ["-host", *[str(t) for t in targets]]


@ENGINES.decorator("nmap")
class NmapEngine(ProbeEngine):
    name = "nmap"
    stage = ProbeStage.PORT_SERVICE
    binary = "nmap"
    design_ref = "§5.2.1 端口服务层（服务/版本精细探测）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        timing = {"L0": "-T1", "L1": "-T2", "L2": "-T3", "L3": "-T4"}[profile.value]
        return ["nmap", timing, "-sV", "--script", "safe", "-oX", "-", *[str(t) for t in targets]]


@ENGINES.decorator("fingerprintx")
class FingerprintXEngine(ProbeEngine):
    name = "fingerprintx"
    stage = ProbeStage.FINGERPRINT
    binary = "fingerprintx"
    design_ref = "§5.2.1 指纹层（模态三 xprobe）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["fingerprintx", "--json", *[str(t) for t in targets]]


@ENGINES.decorator("nerva")
class NervaEngine(ProbeEngine):
    name = "nerva"
    stage = ProbeStage.FINGERPRINT
    binary = "nerva"
    design_ref = "§5.2.1 指纹层（低风险服务指纹）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["nerva", "--json", *[str(t) for t in targets]]


@ENGINES.decorator("observerward")
class ObserverWardEngine(ProbeEngine):
    name = "observerward"
    stage = ProbeStage.FINGERPRINT
    binary = "observerward"
    design_ref = "§5.2.1 指纹层（Web 指纹 / FingerprintHub）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["observerward", "--json", "--target", *[str(t) for t in targets]]


@ENGINES.decorator("httpx")
class HttpxEngine(ProbeEngine):
    name = "httpx"
    stage = ProbeStage.FINGERPRINT
    binary = "httpx"
    design_ref = "§4.4 #11（Favicon Hash / SSL 证书链 / DOM）"

    def build_command(self, targets: Iterable[str], profile: ScanProfile) -> list[str]:
        return ["httpx", "-json", "-title", "-tech-detect", "-favicon", "-l", *[str(t) for t in targets]]


def build_engines(stage: ProbeStage | None = None) -> dict[str, ProbeEngine]:
    """按阶段实例化引擎（默认全量）。"""

    instances: dict[str, ProbeEngine] = {}
    for name, cls in ENGINES:
        if stage is None or cls.stage == stage:
            instances[name] = cls()
    return instances