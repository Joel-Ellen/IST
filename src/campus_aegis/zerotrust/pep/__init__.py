"""三执行点 PEP（设计方案 §5.8.2）。"""

from campus_aegis.zerotrust.pep.base import PepAction, PepExecutor, PepResult
from campus_aegis.zerotrust.pep.cilium import CiliumEbpfPolicy
from campus_aegis.zerotrust.pep.openziti import OpenZitiSessionRevoker
from campus_aegis.zerotrust.pep.packetfence import PacketFenceCoa
from campus_aegis.zerotrust.pep.registry import PEP_REGISTRY, build_pep_registry

__all__ = [
    "PepExecutor",
    "PepAction",
    "PepResult",
    "PacketFenceCoa",
    "CiliumEbpfPolicy",
    "OpenZitiSessionRevoker",
    "PEP_REGISTRY",
    "build_pep_registry",
]