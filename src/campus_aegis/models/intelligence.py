"""威胁情报与 ATT&CK 技术（设计方案 §4.4 #12 / §5.5.2；附录 A Intel / Technique）。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import Field

from campus_aegis.core.types import Confidence, Json
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import TacticPhase


class IntelType(str, Enum):
    IOC_IP = "ioc_ip"
    IOC_DOMAIN = "ioc_domain"
    IOC_HASH = "ioc_hash"
    IOC_URL = "ioc_url"
    CVE = "cve"
    EPSS = "epss"
    CAMPAIGN = "campaign"
    THREAT_ACTOR = "threat_actor"


class IntelSource(str, Enum):
    MISP = "misp"
    OPENCTI = "opencti"
    NVD = "nvd"
    CNNVD = "cnnvd"
    FIRST_EPSS = "first_epss"
    STIX_TAXII = "stix_taxii"
    INTERNAL = "internal"


class IntelItem(AegisModel):
    """情报条目（STIX 2.1 对齐，双向互通见 §5.9）。"""

    intel_id: str
    intel_type: IntelType
    value: str
    source: IntelSource = IntelSource.INTERNAL
    stix_id: str | None = None
    confidence: Confidence = 0.5
    severity: str | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    valid_until: datetime | None = None
    references: list[str] = Field(default_factory=list)
    raw: Json = Field(default_factory=dict)


class Technique(AegisModel):
    """ATT&CK 技术与 D3FEND 缓解（§5.7.1 知识库第 5 类）。"""

    technique_id: str
    attck_id: str
    name: str
    tactic: TacticPhase
    platform: list[str] = Field(default_factory=list)
    detection_hints: list[str] = Field(default_factory=list)
    d3fend_ids: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)