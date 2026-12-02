"""L1 签名层（设计方案 §5.5.1：Suricata 规则 / Sigma / Wazuh 规则 / IOC 碰撞）。"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from campus_aegis.core.events import Event, EventType
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.detection import Alert, DetectionLayer
from campus_aegis.models.intelligence import IntelItem, IntelType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class SignatureLayer:
    """签名与情报碰撞层（高精确告警来源）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self._ioc: dict[str, list[IntelItem]] = {}
        self._sigma: list[dict[str, Any]] = []

    # -- 规则与情报加载 ----------------------------------------------------------------
    def load_sigma_rules(self, path: str) -> int:
        """TODO(§5.5.1): 加载 Sigma 规则并转换为内部匹配器（sigma-cli / pySigma）。"""

        raise NotImplementedError("Sigma 规则加载尚未实现（§5.5.1）")

    def load_ioc(self, items: Iterable[IntelItem]) -> int:
        """加载情报（MISP/OpenCTI/STIX），按类型建索引。"""

        count = 0
        for item in items:
            self._ioc.setdefault(item.value.lower(), []).append(item)
            count += 1
        logger.info("IOC 情报加载: %d 条（类型 %s）", count, sorted({i.intel_type.value for i in items}))
        return count

    # -- 检测 -------------------------------------------------------------------------
    def ioc_match(self, event: Event) -> list[Alert]:
        """对事件载荷做 IOC 碰撞（IP/域名/哈希）。"""

        alerts: list[Alert] = []
        payload = event.payload.get("raw", event.payload)
        candidates = _iter_values(payload)
        for value in candidates:
            hits = self._ioc.get(str(value).lower())
            if not hits:
                continue
            for item in hits:
                alerts.append(
                    Alert(
                        alert_id=f"al-ioc-{item.intel_id}-{event.event_id[-6:]}",
                        rule_id=f"ioc:{item.intel_type.value}:{item.intel_id}",
                        engine="ioc",
                        layer=DetectionLayer.L1_SIGNATURE,
                        title=f"情报碰撞命中 {item.intel_type.value}={item.value}",
                        severity=_severity_from_intel(item),
                        device_uuid=payload.get("device_uuid"),
                        confidence=item.confidence,
                        evidence_ids=[item.intel_id, event.event_id],
                        trace_id=event.trace_id,
                        raw_excerpt=str(value)[:200],
                        needs_review=True,
                    )
                )
        return alerts

    def from_suricata_eve(self, event: Event) -> Alert | None:
        """把 Suricata EVE 告警事件规范化为平台 Alert（§4.4 #7 → §5.5.1 L1）。"""

        if event.event_type != EventType.ALERT:
            return None
        payload = event.payload.get("raw", event.payload)
        rule_id = str(payload.get("rule_id") or payload.get("rule", {}).get("id") or "unknown")
        return Alert(
            alert_id=f"al-{rule_id}-{event.event_id[-6:]}",
            rule_id=rule_id,
            engine="suricata",
            layer=DetectionLayer.L1_SIGNATURE,
            title=str(payload.get("title") or "suricata alert"),
            severity=_severity_from_number(payload.get("severity_raw")),
            device_uuid=payload.get("device_uuid"),
            attck_ids=list(payload.get("attck_ids") or []),
            confidence=0.9,
            evidence_ids=[event.event_id],
            trace_id=event.trace_id,
            raw_excerpt=str(payload.get("raw_excerpt") or "")[:500],
            needs_review=True,
            created_at=utcnow(),
        )

    def detect(self, event: Event) -> list[Alert]:
        alerts: list[Alert] = []
        suricata = self.from_suricata_eve(event)
        if suricata:
            alerts.append(suricata)
        alerts.extend(self.ioc_match(event))
        return alerts


def _iter_values(node: Any, depth: int = 0) -> Iterable[str]:
    if depth > 4:
        return
    if isinstance(node, dict):
        for value in node.values():
            yield from _iter_values(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            yield from _iter_values(value, depth + 1)
    elif isinstance(node, str):
        yield node
        yield from re.findall(r"[A-Za-z0-9._:-]{6,}", node)


def _severity_from_intel(item: IntelItem) -> Any:
    from campus_aegis.core.constants import RiskLevel

    mapping = {"critical": RiskLevel.CRITICAL, "high": RiskLevel.HIGH, "medium": RiskLevel.MEDIUM, "low": RiskLevel.LOW}
    return mapping.get((item.severity or "").lower(), RiskLevel.HIGH if item.intel_type == IntelType.CAMPAIGN else RiskLevel.MEDIUM)


def _severity_from_number(value: Any) -> Any:
    from campus_aegis.core.constants import RiskLevel

    try:
        num = int(value)
    except (TypeError, ValueError):
        return RiskLevel.MEDIUM
    return {1: RiskLevel.CRITICAL, 2: RiskLevel.HIGH, 3: RiskLevel.MEDIUM, 4: RiskLevel.LOW}.get(num, RiskLevel.MEDIUM)