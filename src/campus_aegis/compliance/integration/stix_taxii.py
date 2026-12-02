"""STIX 2.1 / TAXII 双向互通（设计方案 §4.6 / §5.9：与既有态势感知平台双向告警）。"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.models.intelligence import IntelItem


class StixTaxiiClient:
    """STIX/TAXII 客户端（占位）。"""

    def __init__(self, *, endpoint: str = "", api_key: str | None = None) -> None:
        self.endpoint = endpoint
        self.api_key = api_key

    def pull_intel(self, collection: str = "default") -> list[IntelItem]:
        """TODO(§4.6): TAXII 2.1 collections 拉取 → STIX 2.1 → `IntelItem`。"""

        raise NotImplementedCapabilityError("StixTaxiiClient.pull_intel", "§4.6 / §5.9 情报互通")

    def push_alerts(self, alerts: list[dict[str, Any]]) -> dict[str, Any]:
        """TODO(§4.6): 平台告警 → STIX Indicator/Sighting → 推送既有态势感知平台。"""

        raise NotImplementedCapabilityError("StixTaxiiClient.push_alerts", "§4.6 / §5.9 情报互通")