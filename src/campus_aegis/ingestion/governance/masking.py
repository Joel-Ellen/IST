"""PII 脱敏网关（设计方案 §5.9）。

生产：Microsoft Presidio（正则 + NER）识别，对学工号、姓名、手机号、身份证号、邮箱、
宿舍门牌号实施 AES-FF1 格式保留加密（FPE）或一致性哈希假名化。
框架阶段：`StubMaskingGateway` 提供可运行的正则识别 + 一致性哈希假名化，
`PresidioMaskingGateway` 调用实际 Analyzer，并在本地实施带密钥一致性假名化。
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ConfigurationError, NotImplementedCapabilityError
from campus_aegis.core.types import Json
from campus_aegis.ingestion.governance.masking_base import MaskingGateway
from campus_aegis.ingestion.governance.presidio import PresidioMaskingGateway

# 与 §5.9 一致的实体类型（默认启用）
DEFAULT_PATTERNS: dict[str, re.Pattern[str]] = {
    "phone": re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)"),
    "id_card": re.compile(r"(?<!\d)(\d{17}[\dXx]|\d{15})(?!\d)"),
    "email": re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"),
    "student_staff_id": re.compile(r"(?<![A-Za-z0-9])(20\d{9}|20\d{8}|\d{8,10})(?![A-Za-z0-9])"),
    "dorm_room": re.compile(r"([A-Z]?\d{1,3}栋-\d{3,4}室)"),
    "ipv4": re.compile(r"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)"),
}


class StubMaskingGateway(MaskingGateway):
    """本地正则 + 一致性哈希假名化（框架默认，无外部依赖）。"""

    backend = "stub"

    def __init__(self, *, salt: str = "campus-aegis-dev-salt", entity_types: list[str] | None = None, mask_ip: bool = False) -> None:
        self.salt = salt
        self.mask_ip = mask_ip
        self.entity_types = entity_types or [
            "phone",
            "id_card",
            "email",
            "student_staff_id",
            "dorm_room",
        ]
        self.hits: dict[str, int] = {}

    def pseudonymize(self, value: str, entity_type: str) -> str:
        digest = hashlib.sha256(f"{self.salt}|{entity_type}|{value}".encode()).hexdigest()[:12]
        return f"<{entity_type}:{digest}>"

    def mask_text(self, text: str) -> tuple[str, list[str]]:
        found: list[str] = []
        result = text
        for entity_type in self.entity_types:
            pattern = DEFAULT_PATTERNS.get(entity_type)
            if pattern is None:
                continue

            def _sub(match: re.Match[str], _t: str = entity_type) -> str:
                found.append(_t)
                self.hits[_t] = self.hits.get(_t, 0) + 1
                return self.pseudonymize(match.group(1), _t)

            result = pattern.sub(_sub, result)
        if self.mask_ip:
            result = DEFAULT_PATTERNS["ipv4"].sub(lambda m: self.pseudonymize(m.group(1), "ipv4"), result)
        return result, found

    def mask_payload(self, payload: Json) -> tuple[Json, int]:
        hits = 0

        def _walk(node: Any) -> Any:
            nonlocal hits
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v) for v in node]
            if isinstance(node, str):
                masked, found = self.mask_text(node)
                hits += len(found)
                return masked
            return node

        return _walk(payload), hits  # type: ignore[return-value]


class DisabledMaskingGateway(MaskingGateway):
    """关闭脱敏（仅限 D4 气隙内的隔离测试环境；生产禁止）。"""

    backend = "off"

    def mask_text(self, text: str) -> tuple[str, list[str]]:
        return text, []

    def mask_payload(self, payload: Json) -> tuple[Json, int]:
        return payload, 0

    def pseudonymize(self, value: str, entity_type: str) -> str:
        return value


def build_masking_gateway(settings: Settings) -> MaskingGateway:
    backend = settings.compliance.masking_backend
    if settings.app.runtime_profile == "production" and backend != "presidio":
        raise ConfigurationError("Production requires the Presidio masking backend")
    if backend == "stub":
        return StubMaskingGateway(entity_types=[t for t in settings.compliance.pii_entity_types if t in DEFAULT_PATTERNS])
    if backend == "presidio":
        return PresidioMaskingGateway(settings)
    if backend == "off":
        return DisabledMaskingGateway()
    raise NotImplementedCapabilityError(f"masking_backend={backend}", "§5.9")
