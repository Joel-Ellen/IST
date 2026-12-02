"""防篡改审计链（设计方案 §5.9，M19 ≥99.9%）。"""

from campus_aegis.compliance.audit.chain import AuditChain, InMemoryHashChain, build_audit_chain
from campus_aegis.compliance.audit.immudb import ImmudbAuditClient
from campus_aegis.compliance.audit.reconcile import Reconciler
from campus_aegis.compliance.audit.ring_buffer import DiskRingBuffer

__all__ = ["AuditChain", "InMemoryHashChain", "build_audit_chain", "ImmudbAuditClient", "DiskRingBuffer", "Reconciler"]