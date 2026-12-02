"""第一阶段：全谱系无损优先检测（设计方案 §5.4.1，保 M4 ≥95%）。

- 有 Agent 主机：Wazuh 软件包清单/内核版本/CIS SCA + Trivy 镜像与固件 SBOM
  → 本地 NVD/CNNVD 库 **零网络扰动 100% 被动 CVE 匹配**；
- 无 Agent 设备：交 `targeted_nuclei.TargetedNucleiRunner` 做指纹定向探测；
- 配置基线：等保 2.0 + CIS + 校园专项（弱口令、默认端口、暴露服务、未关调试接口）。
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.asset import Asset, Software
from campus_aegis.models.risk import ConfigBaselineCheck, Vulnerability, VulnSource

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: 校园专项基线检查（§5.4.1）
CAMPUS_BASELINE_CHECKS: tuple[dict[str, Any], ...] = (
    {"check_id": "campus-weak-password", "category": "weak_password", "severity": "high", "framework": "campus_special"},
    {"check_id": "campus-default-port", "category": "default_port", "severity": "medium", "framework": "campus_special"},
    {"check_id": "campus-exposed-service", "category": "exposed_service", "severity": "high", "framework": "campus_special"},
    {"check_id": "campus-debug-interface", "category": "debug_interface", "severity": "medium", "framework": "campus_special"},
    {"check_id": "cis-level1-server", "category": "cis_sca", "severity": "medium", "framework": "cis"},
    {"check_id": "djcp2-level3", "category": "djcp", "severity": "high", "framework": "djcp2"},
)


class PassiveCveMatcher:
    """被动 CVE 匹配器（CPE/版本区间比对，零网络扰动）。"""

    def __init__(self, container: ServiceContainer | None = None, *, vuln_db: Iterable[Vulnerability] = ()) -> None:
        self.container = container
        self._db: list[Vulnerability] = list(vuln_db)

    def load_local_db(self) -> int:
        """加载本地 NVD/CNNVD 库（D4 气隙为离线包）。

        TODO(§5.4.1): 接离线 NVD/CNNVD 数据文件与 EPSS 周更（§7.5）。
        """

        raise NotImplementedCapabilityError("PassiveCveMatcher.load_local_db", "§5.4.1 / §9 漏洞与攻击图")

    def register(self, vuln: Vulnerability) -> None:
        self._db.append(vuln)

    def match_software(self, software: Software) -> list[Vulnerability]:
        """按 CPE / 产品名 + 版本区间匹配（框架实现：精确 CPE 或产品名前缀比对）。

        版本区间语法：``<1.25.0``、``<=1.24.2``、``>=1.0,<1.25.0``、``==1.24.0``；
        未提供软件版本时保守匹配（召回优先，M4 由人工复核压误报）。
        """

        hits: list[Vulnerability] = []
        for vuln in self._db:
            cpe_hit = bool(software.cpe and software.cpe in vuln.affected_cpe)
            if cpe_hit:
                if _version_matches(software.version, vuln.affected_version_range):
                    hits.append(vuln)
                continue
            if (vuln.affected_product and software.name
                    and vuln.affected_product.lower() in software.name.lower()
                    and _version_matches(software.version, vuln.affected_version_range)):
                hits.append(vuln)
        return hits

    def match_asset(self, asset: Asset) -> list[dict[str, Any]]:
        """对资产全量软件/固件做被动匹配，返回 (software, vuln) 记录。"""

        results: list[dict[str, Any]] = []
        for software in asset.software:
            for vuln in self.match_software(software):
                results.append(
                    {
                        "asset_id": asset.asset_id,
                        "device_uuid": asset.device_uuid,
                        "software": software.name,
                        "version": software.version,
                        "vuln": vuln,
                        "method": "passive_cpe_match",
                        "network_disturbance": False,
                    }
                )
        logger.debug("被动匹配 %s → %d 条", asset.asset_id, len(results))
        return results

    def baseline_checks(self, asset: Asset) -> list[ConfigBaselineCheck]:
        """生成配置基线检查项（结果由 Wazuh SCA / Trivy 回填）。"""

        return [
            ConfigBaselineCheck(
                check_id=item["check_id"],
                framework=item["framework"],
                category=item["category"],
                severity=item["severity"],
                target_type="asset",
                rule_ref=f"{item['framework']}:{item['check_id']}",
            )
            for item in CAMPUS_BASELINE_CHECKS
        ]

    @staticmethod
    def make_vuln(cve: str, *, cvss: float, epss: float = 0.0, cpe: list[str] | None = None, product: str | None = None) -> Vulnerability:
        return Vulnerability(
            vuln_id=cve.lower(),
            cve=cve,
            cvss_base=cvss,
            epss=epss,
            affected_cpe=cpe or [],
            affected_product=product,
            source=VulnSource.PASSIVE_MATCH,
        )


_SPEC_RE = re.compile(r"(<=|>=|<|>|==|=)?\s*v?([0-9][0-9A-Za-z._-]*)")


def _version_tuple(value: str) -> tuple[int, ...]:
    """宽松版本解析：比较数字段（1.24.0p1 → (1,24,0,1)）。"""

    return tuple(int(part) for part in re.findall(r"\d+", value)[:6])


def _version_matches(version: str | None, spec: str | None) -> bool:
    """版本区间匹配；未给版本按召回优先处理，无区间视为匹配。"""

    if not spec:
        return True
    if not version:
        return True
    current = _version_tuple(version)
    for token in re.split(r"[,;\s]+", spec.strip()):
        if not token:
            continue
        match = _SPEC_RE.match(token)
        if not match:
            continue
        operator, bound_text = match.group(1) or "==", match.group(2)
        bound = _version_tuple(bound_text)
        width = max(len(current), len(bound))
        left = current + (0,) * (width - len(current))
        right = bound + (0,) * (width - len(bound))
        comparisons = {
            "<": left < right,
            "<=": left <= right,
            ">": left > right,
            ">=": left >= right,
            "==": left == right,
            "=": left == right,
        }
        if not comparisons.get(operator, True):
            return False
    return True