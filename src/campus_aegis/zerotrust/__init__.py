"""T8 零信任访问控制与自动化处置（设计方案 §5.8，M11/M12/M13）。"""

from campus_aegis.zerotrust.approval import ApprovalDecision, ApprovalMatrix, ApprovalRequest
from campus_aegis.zerotrust.pdp import CasbinPdp, MemoryPdp, PolicyDecision, build_pdp
from campus_aegis.zerotrust.trust_score import TrustScoreEngine
from campus_aegis.zerotrust.verification import ResponseVerifier, VerificationResult

__all__ = [
    "PolicyDecision",
    "MemoryPdp",
    "CasbinPdp",
    "build_pdp",
    "TrustScoreEngine",
    "ApprovalMatrix",
    "ApprovalRequest",
    "ApprovalDecision",
    "ResponseVerifier",
    "VerificationResult",
]