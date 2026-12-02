"""审计双写对账（设计方案 §5.9：immudb 与 ClickHouse 热副本每日对账，M19）。"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.audit import AuditRecord

logger = get_logger(__name__)


class Reconciler:
    """对账器（框架阶段：两个记录集合的哈希比对；生产接 ClickHouse 查询）。"""

    def __init__(self, *, tolerance: int = 0) -> None:
        self.tolerance = tolerance

    def reconcile(self, primary: Iterable[AuditRecord], replica_ids: Iterable[str]) -> dict[str, Any]:
        primary_list = list(primary)
        primary_ids = {r.record_id for r in primary_list}
        replica = set(replica_ids)
        missing_in_replica = sorted(primary_ids - replica)
        extra_in_replica = sorted(replica - primary_ids)
        diffs = len(missing_in_replica) + len(extra_in_replica)
        result = {
            "primary_count": len(primary_list),
            "replica_count": len(replica),
            "missing_in_replica": missing_in_replica[:50],
            "extra_in_replica": extra_in_replica[:50],
            "diff_count": diffs,
            "consistent": diffs <= self.tolerance,
            "reconciled_at": utcnow().isoformat(),
        }
        if diffs > self.tolerance:
            logger.error("审计双写对账不一致: %d 条差异（M19 风险）", diffs)
        return result