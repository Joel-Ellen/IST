"""审计链：哈希链 + Merkle 包含证明（设计方案 §5.9）。

安全事件、智能体推理轨迹（Agent Trajectory）、MCP 工具调用参数、零信任处置指令实时写入
不可变存储；Merkle 哈希树为每条记录生成密码学包含证明（Inclusion Proof），
周期性一致性校验发现历史字节篡改即触发最高级告警；另保留 ClickHouse 热查询副本，每日双写对账。
"""

from __future__ import annotations

import hashlib
import threading
from abc import ABC, abstractmethod
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import AuditChainError
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.audit import AuditCategory, AuditRecord, InclusionProof

logger = get_logger(__name__)


class AuditChain(ABC):
    """审计链接口。"""

    backend: str = "abstract"

    @abstractmethod
    def append(
        self,
        *,
        category: AuditCategory | str,
        actor: str,
        action: str,
        target: str | None = None,
        params: dict[str, Any] | None = None,
        trace_id: str | None = None,
        task_id: str | None = None,
        incident_id: str | None = None,
        severity: str = "info",
    ) -> AuditRecord: ...

    @abstractmethod
    def verify_integrity(self) -> dict[str, Any]: ...

    @abstractmethod
    def proof(self, record_id: str) -> InclusionProof | None: ...

    @abstractmethod
    def stats(self) -> dict[str, Any]: ...

    @abstractmethod
    def records(self, *, limit: int = 100, category: str | None = None) -> list[AuditRecord]: ...


class InMemoryHashChain(AuditChain):
    """内存哈希链 + Merkle 树（框架默认实现，可完整验证防篡改语义）。"""

    backend = "memory"

    def __init__(self, *, merkle_block: int = 16) -> None:
        self._lock = threading.RLock()
        self._records: list[AuditRecord] = []
        self._index: dict[str, int] = {}
        self._merkle_block = merkle_block
        self._last_hash = "0" * 64

    def append(
        self,
        *,
        category: AuditCategory | str,
        actor: str,
        action: str,
        target: str | None = None,
        params: dict[str, Any] | None = None,
        trace_id: str | None = None,
        task_id: str | None = None,
        incident_id: str | None = None,
        severity: str = "info",
    ) -> AuditRecord:
        cat = AuditCategory(category) if isinstance(category, str) else category
        with self._lock:
            record = AuditRecord(
                record_id=new_event_id("aud"),
                ts=utcnow(),
                category=cat,
                actor=actor,
                action=action,
                target=target,
                params_masked=params or {},
                trace_id=trace_id,
                task_id=task_id,
                incident_id=incident_id,
                severity=severity,  # type: ignore[arg-type]
                prev_hash=self._last_hash,
                immudb_index=len(self._records),
            )
            record.compute_hash()
            self._last_hash = record.record_hash or self._last_hash
            self._records.append(record)
            self._index[record.record_id] = len(self._records) - 1
            return record

    def verify_integrity(self) -> dict[str, Any]:
        """一致性校验：逐条重算哈希与链式 prev_hash；发现篡改返回 tampered 列表。"""

        tampered: list[str] = []
        expected_prev = "0" * 64
        with self._lock:
            snapshot = list(self._records)
        for record in snapshot:
            recomputed = hashlib.sha256(record.canonical_payload().encode("utf-8")).hexdigest()
            if recomputed != record.record_hash or record.prev_hash != expected_prev:
                tampered.append(record.record_id)
            expected_prev = record.record_hash or expected_prev
        result = {
            "backend": self.backend,
            "records": len(snapshot),
            "tampered": tampered,
            "consistent": not tampered,
            "merkle_root": self.merkle_root(),
            "checked_at": utcnow().isoformat(),
        }
        if tampered:
            logger.critical("审计链一致性校验失败：检测到 %d 条被篡改记录（最高级告警，§5.9）", len(tampered))
        return result

    def merkle_root(self) -> str:
        with self._lock:
            hashes = [r.record_hash or "" for r in self._records]
        return _merkle_root(hashes)

    def proof(self, record_id: str) -> InclusionProof | None:
        with self._lock:
            index = self._index.get(record_id)
            if index is None:
                return None
            hashes = [r.record_hash or "" for r in self._records]
        siblings = _merkle_proof(hashes, index)
        leaf = hashes[index]
        root = _merkle_root(hashes)
        verified = _verify_proof(leaf, siblings, index, root)
        return InclusionProof(leaf=leaf, root=root, index=index, siblings=[s for _, s in siblings], verified=verified, verified_at=utcnow())

    def records(self, *, limit: int = 100, category: str | None = None) -> list[AuditRecord]:
        with self._lock:
            pool = list(self._records)
        if category:
            pool = [r for r in pool if r.category.value == category]
        return pool[-limit:]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            by_category: dict[str, int] = {}
            for record in self._records:
                by_category[record.category.value] = by_category.get(record.category.value, 0) + 1
            return {
                "backend": self.backend,
                "records": len(self._records),
                "by_category": by_category,
                "merkle_root": self.merkle_root(),
                "head_hash": self._last_hash,
            }


def _hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(f"{left}{right}".encode()).hexdigest()


def _merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return "0" * 64
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _merkle_proof(hashes: list[str], index: int) -> list[tuple[str, str]]:
    """返回 [(方向, 兄弟哈希)]，方向 left/right 表示兄弟节点位置。"""

    level = list(hashes)
    idx = index
    proof: list[tuple[str, str]] = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = idx ^ 1
        direction = "right" if sibling > idx else "left"
        proof.append((direction, level[sibling]))
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def _verify_proof(leaf: str, proof: list[tuple[str, str]], index: int, root: str) -> bool:
    current = leaf
    for direction, sibling in proof:
        current = _hash_pair(sibling, current) if direction == "left" else _hash_pair(current, sibling)
    return current == root


def build_audit_chain(settings: Settings) -> AuditChain:
    if settings.compliance.audit_backend in {"database", "immudb"}:
        from pathlib import Path

        from campus_aegis.compliance.audit.database import DatabaseAuditChain
        configured = settings.storage.business_database_url
        path = Path(settings.compliance.audit_database_path).expanduser()
        target = configured.get_secret_value() if configured else (path if path.is_absolute() else settings.config_dir.parent / path)
        anchor = None
        if settings.compliance.audit_backend == "immudb":
            from campus_aegis.compliance.audit.immudb import ImmudbAuditClient

            anchor = ImmudbAuditClient(settings)
        return DatabaseAuditChain(target, anchor=anchor)
    if settings.compliance.audit_backend == "memory":
        return InMemoryHashChain()
    raise AuditChainError(f"未知审计后端: {settings.compliance.audit_backend}")

