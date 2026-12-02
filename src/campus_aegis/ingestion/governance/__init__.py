"""数据治理：PII 脱敏、ECS 标准化、质量稽核（§4.2 L2 / §5.9）。"""

from campus_aegis.ingestion.governance.masking import (
    MaskingGateway,
    StubMaskingGateway,
    build_masking_gateway,
)
from campus_aegis.ingestion.governance.normalize import EcsNormalizer
from campus_aegis.ingestion.governance.quality import QualityAuditor, QualityVerdict

__all__ = [
    "MaskingGateway",
    "StubMaskingGateway",
    "build_masking_gateway",
    "EcsNormalizer",
    "QualityAuditor",
    "QualityVerdict",
]