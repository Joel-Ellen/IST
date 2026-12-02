"""隐私合规：分类分级 + 目的限定查询 + FPE（设计方案 §5.9）。

对照《数据安全法》《个人信息保护法》《GB/T 35273》与高校数据分类分级指南；
对学工号、姓名、手机号、身份证号、邮箱、宿舍门牌号实施 AES-FF1 格式保留加密（FPE）
或一致性哈希假名化；智能体查询带目的标签，越权查询被网关拒绝并审计。
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.errors import NotImplementedCapabilityError, PermissionDeniedError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class DataClassification(str, Enum):
    """数据分类分级（高校数据分类分级指南对齐）。"""

    PUBLIC = "L1_public"  # 公开
    INTERNAL = "L2_internal"  # 内部
    SENSITIVE = "L3_sensitive"  # 敏感
    HIGHLY_SENSITIVE = "L4_highly_sensitive"  # 高度敏感（个人身份信息、门禁轨迹等）


class PurposeTag(str, Enum):
    """查询目的标签（目的限定，§5.9）。"""

    ASSET_MANAGEMENT = "asset_management"
    SECURITY_RESPONSE = "security_response"
    THREAT_HUNTING = "threat_hunting"
    COMPLIANCE_AUDIT = "compliance_audit"
    INCIDENT_INVESTIGATION = "incident_investigation"
    REPORTING = "reporting"


#: PII 实体 → 默认分级
PII_CLASSIFICATION: dict[str, DataClassification] = {
    "student_id": DataClassification.SENSITIVE,
    "staff_id": DataClassification.SENSITIVE,
    "person_name": DataClassification.SENSITIVE,
    "phone": DataClassification.HIGHLY_SENSITIVE,
    "id_card": DataClassification.HIGHLY_SENSITIVE,
    "email": DataClassification.SENSITIVE,
    "dorm_room": DataClassification.SENSITIVE,
    "door_access_trace": DataClassification.HIGHLY_SENSITIVE,
}

#: 目的 → 允许访问的分级上限
PURPOSE_ALLOWANCE: dict[PurposeTag, DataClassification] = {
    PurposeTag.ASSET_MANAGEMENT: DataClassification.INTERNAL,
    PurposeTag.SECURITY_RESPONSE: DataClassification.HIGHLY_SENSITIVE,
    PurposeTag.INCIDENT_INVESTIGATION: DataClassification.HIGHLY_SENSITIVE,
    PurposeTag.THREAT_HUNTING: DataClassification.SENSITIVE,
    PurposeTag.COMPLIANCE_AUDIT: DataClassification.SENSITIVE,
    PurposeTag.REPORTING: DataClassification.INTERNAL,
}


class PiiGateway:
    """PII 访问网关（分类分级 + 目的限定 + 假名化/FPE）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.masking = container.get("masking_gateway") if container is not None else None
        self.guardrails = container.get("guardrails") if container is not None else None
        self.audit = container.get("audit_chain") if container is not None else None

    def classify(self, entity_type: str) -> DataClassification:
        return PII_CLASSIFICATION.get(entity_type, DataClassification.INTERNAL)

    def authorize(self, *, role: str, purpose: PurposeTag | str, entity_types: list[str]) -> dict[str, Any]:
        """目的限定授权：越权即拒绝并审计（§5.9）。"""

        purpose_tag = PurposeTag(purpose) if isinstance(purpose, str) else purpose
        allowed_max = PURPOSE_ALLOWANCE.get(purpose_tag, DataClassification.INTERNAL)
        order = [c.value for c in DataClassification]
        denied = [e for e in entity_types if order.index(self.classify(e).value) > order.index(allowed_max.value)]
        decision = {
            "role": role,
            "purpose": purpose_tag.value,
            "allowed_max": allowed_max.value,
            "requested": entity_types,
            "denied_entities": denied,
            "authorized": not denied,
        }
        if self.audit is not None:
            self.audit.append(
                category="pii_query",
                actor=role,
                action=f"pii_authorize:{purpose_tag.value}",
                params=decision,
                severity="warning" if denied else "info",
            )
        if denied:
            if self.guardrails is not None:
                self.guardrails.supervise_pii_query(role=role, purpose_tag=purpose_tag.value, entity_types=denied)
            raise PermissionDeniedError(f"目的 {purpose_tag.value} 不允许访问 {denied}", detail=decision)
        return decision

    def pseudonymize(self, value: str, entity_type: str) -> str:
        """一致性哈希假名化（同值同假名，可跨表关联）。"""

        if self.masking is None:
            raise PermissionDeniedError("脱敏网关不可用")
        return self.masking.pseudonymize(value, entity_type)

    def fpe_encrypt(self, value: str, *, tweak: str = "") -> str:
        """AES-FF1 格式保留加密（占位）。

        TODO(§5.9): 接 FF1/FF3-1 实现（密钥入 Vault/KMS），保留格式（如学号长度与前缀）。
        """

        raise NotImplementedCapabilityError("PiiGateway.fpe_encrypt(AES-FF1)", "§5.9 FPE")

    def mask(self, text: str) -> tuple[str, list[str]]:
        if self.masking is None:
            return text, []
        return self.masking.mask_text(text)

    def standards(self) -> list[str]:
        return list(self.container.settings.compliance.classification_standard) if self.container else []


class ComplianceChecklist(AegisModel):
    """合规检查项（年度合规审计，§5.9 / §10）。"""

    check_id: str
    regulation: str
    requirement: str
    status: str = "not_assessed"  # compliant / partial / non_compliant / not_assessed
    evidence: list[str] = Field(default_factory=list)
    owner: str | None = None