"""采集管道：脱敏 → ECS 标准化 → 质量稽核 → 发布（设计方案 §4.2 L2 / §4.1 合规内建）。"""

from __future__ import annotations

from collections.abc import Iterable
from threading import RLock
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import EventBusError
from campus_aegis.core.events import Event
from campus_aegis.core.logging import get_logger
from campus_aegis.ingestion.base import RawRecord, SourceAdapter, parse_many

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class IngestPipeline:
    """数据入湖管道。

    顺序不可调换：`masking` 必须在数据入图谱/入模型上下文之前生效（§5.9 合规内建）。
    """

    def __init__(self, container: ServiceContainer) -> None:
        self.container = container
        self.masking = container.get("masking_gateway")
        self.normalizer = container.get("ecs_normalizer")
        self.quality = container.get("quality_auditor")
        self.bus = container.get("event_bus")
        self.audit = container.get("audit_chain")
        self.evidence = container.get("evidence_store")
        self._stats = {"records": 0, "events": 0, "masked_fields": 0, "rejected": 0}
        self._lock = RLock()

    def ingest(self, adapter: SourceAdapter, records: Iterable[RawRecord]) -> list[Event]:
        """处理一批原始记录并发布事件。"""
        with self._lock:
            return self._ingest(adapter, records)

    def _ingest(self, adapter: SourceAdapter, records: Iterable[RawRecord]) -> list[Event]:
        events = parse_many(adapter, records)
        accepted, verdicts = self._preprocess(events)
        self._stats["records"] += len(events)
        batch_enabled = bool(getattr(self.container.settings.ingestion, "batch_evidence", True))
        if len(accepted) >= 2 and batch_enabled:
            try:
                return self._publish_batch(adapter, accepted, verdicts)
            except Exception as exc:  # 批量路径失败（如单条冲突）→ 逐条隔离，不重复稽核
                logger.warning("批量证据路径失败，回退逐条处理: %s", exc)
        return self._publish_sequential(adapter, accepted, verdicts)

    def _preprocess(self, events: list[Event]) -> tuple[list[Event], list]:
        """脱敏 → ECS → 质量稽核（每事件一次；批量与逐条路径共用，避免重复计入去重窗口）。"""

        accepted: list[Event] = []
        verdicts: list = []
        for event in events:
            masked, hits = self.masking.mask_payload(event.payload)
            self._stats["masked_fields"] += hits
            event.payload = masked
            event.payload = self.normalizer.normalize(event)
            verdict = self.quality.audit(event)
            if not verdict.accepted:
                self._stats["rejected"] += 1
                logger.warning("质量稽核拒绝事件 type=%s reasons=%s", event.event_type, verdict.reasons)
                continue
            event.headers["quality_score"] = verdict.score
            accepted.append(event)
            verdicts.append(verdict)
        return accepted, verdicts

    def _publish_batch(self, adapter: SourceAdapter, events: list[Event], verdicts: list) -> list[Event]:
        """批量登记 + 批量投递：证据与 outbox 单事务写入，投递一次领租一次回写（§7.4）。"""

        if not events:
            return []
        chunk_size = int(getattr(self.container.settings.ingestion, "evidence_batch_size", 500))
        published: list[Event] = []
        for start in range(0, len(events), chunk_size):
            chunk_events = events[start:start + chunk_size]
            chunk_verdicts = verdicts[start:start + chunk_size]
            items = [
                {"source": event.source, "source_record_id": event.event_id, "evidence_id": event.event_id,
                 "payload": event.payload, "captured_at": event.occurred_at,
                 "actor": f"ingestion:{adapter.name}", "outbound_event": event}
                for event in chunk_events
            ]
            self.evidence.register_many(items)
            receipts = self.evidence.deliver_many(self.bus, [e.event_id for e in chunk_events], raise_on_error=True)
            for event, verdict in zip(chunk_events, chunk_verdicts, strict=True):
                receipt = receipts.get(event.event_id)
                if receipt is None or receipt[1] != "sent":
                    self.quality.forget(verdict)
                    raise EventBusError("Evidence saved; event delivery is pending")
                published.append(receipt[0] if receipt[0] is not None else event)
        self._stats["events"] += len(published)
        return published

    def _publish_sequential(self, adapter: SourceAdapter, events: list[Event], verdicts: list) -> list[Event]:
        published: list[Event] = []
        for event, verdict in zip(events, verdicts, strict=True):
            committed = False
            try:
                self.evidence.register(source=event.source, source_record_id=event.event_id,
                    evidence_id=event.event_id, payload=event.payload, captured_at=event.occurred_at,
                    actor=f"ingestion:{adapter.name}", outbound_event=event)
                committed = True
                self.evidence.deliver_one(self.bus, event_id=event.event_id, raise_on_error=True)
                event, state = self.evidence.outbound_event(event.event_id)
                if state != "sent":
                    raise EventBusError("Evidence saved; event delivery is pending")
            except Exception:
                if not committed:
                    self.quality.forget(verdict)
                raise
            published.append(event)
        self._stats["events"] += len(published)
        return published

    def stats(self) -> dict[str, Any]:
        return dict(self._stats)
