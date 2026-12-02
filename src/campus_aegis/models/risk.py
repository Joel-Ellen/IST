"""漏洞与风险模型（设计方案 §5.4 三阶评估体系；附录 A Vulnerability）。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import Field

from campus_aegis.core.constants import RiskLevel
from campus_aegis.core.types import Confidence, Json
from campus_aegis.models.base import AegisModel, EvidenceMixin, TimestampMixin


class VulnSource(str, Enum):
    NVD = "nvd"
    CNNVD = "cnnvd"
    VENDOR_ADVISORY = "vendor_advisory"
    SCANNER = "scanner"  # nuclei / trivy / openvas
    PASSIVE_MATCH = "passive_match"  # 零扰动被动匹配（§5.4.1）


class VerificationState(str, Enum):
    """PentestGPT 无害验证状态机状态（§5.4.2）。"""

    PENDING = "pending"
    REASONING = "reasoning"
    GENERATING = "generating"
    PARSING = "parsing"
    CONFIRMED = "confirmed"
    REJECTED_FALSE_POSITIVE = "rejected_false_positive"
    INCONCLUSIVE = "inconclusive"


class Vulnerability(AegisModel):
    """漏洞实体。"""

    vuln_id: str
    cve: str | None = None
    cnnvd: str | None = None
    cwe: list[str] = Field(default_factory=list)
    title: str | None = None
    cvss_base: float = 0.0  # CVSS v4 base
    cvss_vector: str | None = None
    epss: float = 0.0
    kev_bool: bool = False  # CISA KEV
    poc_public: bool = False
    affected_cpe: list[str] = Field(default_factory=list)
    affected_product: str | None = None
    affected_version_range: str | None = None
    source: VulnSource = VulnSource.PASSIVE_MATCH
    patch_available: bool = False
    reference_urls: list[str] = Field(default_factory=list)


class HarmlessVerification(TimestampMixin):
    """只读无害验证记录（§5.4.2；验证留痕入审计链）。"""

    verification_id: str
    vuln_id: str
    asset_id: str
    state: VerificationState = VerificationState.PENDING
    primitives_used: list[str] = Field(default_factory=list)  # math_echo / dnslog_oob / static_resource_diff
    requests_made: int = 0
    response_evidence: Json = Field(default_factory=dict)
    destructive_payload_blocked: bool = False
    conclusion: str | None = None
    confidence: Confidence = 0.0
    audit_record_id: str | None = None


class ContextRiskFactors(AegisModel):
    """Rctx 因子（§5.4.3 公式）。

    Rctx = w1*CVSSbase + w2*(10*EPSS) + w3*PathReachability + w4*AssetCriticality
    """

    cvss_base: float = 0.0
    epss: float = 0.0
    path_reachability: float = 0.0  # MulVAL 攻击图可达性
    asset_criticality: float = 3.0  # NetBox 重要度 × 图中心度
    graph_centrality: float = 0.0
    exposure: Json = Field(default_factory=dict)  # 暴露面：端口/服务/ACL 可达
    weights: dict[str, float] = Field(default_factory=dict)
    contributions: dict[str, float] = Field(default_factory=dict)  # SHAP 式因子贡献解释


class RiskAssessment(EvidenceMixin, TimestampMixin):
    """风险评估结论（五级 + 因子贡献解释 + 修复建议）。"""

    risk_id: str
    asset_id: str
    vuln_id: str | None = None
    config_check_id: str | None = None
    level: RiskLevel = RiskLevel.INFO
    rctx: float = 0.0
    factors: ContextRiskFactors = Field(default_factory=ContextRiskFactors)
    verification: HarmlessVerification | None = None
    remediation: str | None = None  # LLM + RAG 生成（设备手册/厂商公告/历史工单）
    itsm_ticket_id: str | None = None
    attack_graph_paths: list[Json] = Field(default_factory=list)  # MulVAL 多跳路径
    due_at: datetime | None = None


class ConfigBaselineCheck(AegisModel):
    """配置基线检查项（等保 2.0 + CIS + 校园专项，§5.4.1）。"""

    check_id: str
    framework: str = "cis"  # cis / djcp2 / campus_special
    category: str | None = None  # weak_password / default_port / exposed_service / debug_interface
    target_type: str = "asset"
    rule_ref: str | None = None
    severity: RiskLevel = RiskLevel.LOW
    passed: bool | None = None
    evidence: Json = Field(default_factory=dict)