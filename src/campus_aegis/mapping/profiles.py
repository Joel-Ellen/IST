"""扫描策略档与校园友好约束（设计方案 §5.2.1）。

L0 静默（仅被动）/ L1 低扰（≤50 pps）/ L2 常规（≤200 pps）/ L3 全速（仅维护窗）；
教学时段自动降档；敏感科研网段自动切"纯被动 + 只读 ARP"。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from datetime import time as dtime

from campus_aegis.core.config import Settings
from campus_aegis.core.constants import SCAN_PROFILE_MAX_PPS, ScanProfile
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


@dataclass(slots=True)
class ProfileDecision:
    """策略档决策结果（含降档原因，写入审计与打点）。"""

    profile: ScanProfile
    max_pps: int | None
    requested: ScanProfile
    reasons: list[str]
    passive_only: bool = False
    allowed: bool = True


class ScanProfilePolicy:
    """策略档裁决器。"""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.scan = settings.scan

    # -- 时间窗 -----------------------------------------------------------------------
    @staticmethod
    def _parse_ranges(ranges: Iterable[str]) -> list[tuple[dtime, dtime]]:
        parsed: list[tuple[dtime, dtime]] = []
        for item in ranges:
            try:
                start_s, end_s = item.split("-")
                parsed.append((_parse_hhmm(start_s), _parse_hhmm(end_s)))
            except ValueError:
                logger.warning("忽略非法时间窗配置: %s", item)
        return parsed

    def in_class_hours(self, moment: datetime) -> bool:
        if not self.scan.exclude_class_hours:
            return False
        current = moment.time()
        return any(start <= current <= end for start, end in self._parse_ranges(self.scan.class_hours))

    def in_maintenance_window(self, moment: datetime) -> bool:
        window = self.scan.maintenance_window
        if not window:
            return False
        ranges = self._parse_ranges([window])
        current = moment.time()
        return any(start <= current <= end for start, end in ranges)

    # -- 网段 -------------------------------------------------------------------------
    def is_sensitive_segment(self, target: str) -> bool:
        for cidr in self.scan.sensitive_segments_passive_only:
            try:
                if ipaddress.ip_address(target) in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    # -- 裁决 -------------------------------------------------------------------------
    def resolve(self, requested: ScanProfile | str, *, target: str | None = None, moment: datetime | None = None) -> ProfileDecision:
        profile = ScanProfile(requested) if isinstance(requested, str) else requested
        reasons: list[str] = []
        now = moment or datetime.now()

        if target and self.is_sensitive_segment(target):
            reasons.append(f"敏感科研网段（{target}）→ 纯被动 + 只读 ARP")
            return ProfileDecision(
                profile=ScanProfile.L0_SILENT,
                max_pps=SCAN_PROFILE_MAX_PPS[ScanProfile.L0_SILENT],
                requested=profile,
                reasons=reasons,
                passive_only=True,
                allowed=True,
            )

        if profile == ScanProfile.L3_FULL and not self.in_maintenance_window(now):
            profile = ScanProfile.L2_NORMAL
            reasons.append("L3 全速仅限维护窗，已降档为 L2")

        if self.in_class_hours(now) and profile in {ScanProfile.L2_NORMAL, ScanProfile.L3_FULL}:
            profile = ScanProfile.L1_LOW
            reasons.append("教学时段自动降档为 L1（≤50 pps）")

        return ProfileDecision(
            profile=profile,
            max_pps=SCAN_PROFILE_MAX_PPS[profile],
            requested=ScanProfile(requested) if isinstance(requested, str) else requested,
            reasons=reasons,
            passive_only=profile == ScanProfile.L0_SILENT,
            allowed=True,
        )


def _parse_hhmm(value: str) -> dtime:
    hour, _, minute = value.strip().partition(":")
    return dtime(hour=int(hour), minute=int(minute or 0))