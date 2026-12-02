"""南向数据源适配器基类（设计方案 §4.4 12 类数据源 / §4.6 适配器插件含健康检查与熔断）。

增量采集契约（§4.6）：
- 具备真实连接的适配器置 ``supports_polling = True`` 并实现 :meth:`fetch_batch`；
  仅有解析契约的适配器保持 ``poll()`` 抛 `NotImplementedCapabilityError`（不伪造数据）；
- ``poll(cursor=...)`` 只负责拉取并封装 `RawRecord`，**不推进游标**；
  游标推进由 :class:`PollingRunner` 在解析与发布全部成功之后执行（at-least-once）。
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import Field

from campus_aegis.core.errors import AdapterError, ConfigurationError, NotImplementedCapabilityError
from campus_aegis.core.events import Event, EventType
from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import UNTRUSTED, Json, TaintTag
from campus_aegis.ingestion.cursors import Cursor, CursorStore
from campus_aegis.models.base import AegisModel


class AdapterHealth(str, Enum):
    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    DOWN = "down"


class RawRecord(AegisModel):
    """南向原始记录（未脱敏、未标准化，默认标记 untrusted，§6.3）。"""

    source: str
    received_at: datetime = Field(default_factory=utcnow)
    payload: Json = Field(default_factory=dict)
    taint: TaintTag = UNTRUSTED
    batch_id: str | None = None


@dataclass(slots=True)
class AdapterStatus:
    """适配器健康状态（M15 接口成功率保障）。"""

    name: str
    health: AdapterHealth = AdapterHealth.UNKNOWN
    last_success_at: datetime | None = None
    last_error: str | None = None
    records_in: int = 0
    events_out: int = 0
    latency_ms_avg: float = 0.0
    circuit_open: bool = False


class CircuitBreaker:
    """简易熔断器（§4.6：每适配器含健康检查与熔断，保障 M15）。"""

    def __init__(self, *, failure_threshold: int = 5, recovery_s: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_s = recovery_s
        self._failures = 0
        self._opened_at: float | None = None
        self._lock = threading.RLock()

    @property
    def is_open(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return False
            if time.monotonic() - self._opened_at >= self.recovery_s:
                self._opened_at = None
                self._failures = 0
                return False  # 半开：允许试探
            return True

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._opened_at = time.monotonic()

    def guard(self) -> None:
        if self.is_open:
            raise AdapterError("熔断器开启，暂停调用该适配器")


class SourceAdapter(ABC):
    """数据源适配器基类。

    子类需声明元数据（source_index/name/title/protocols/components/core_fields/design_ref），
    并实现 `parse()`；`poll()`/`push_receiver()` 为真实对接点，框架阶段抛
    `NotImplementedCapabilityError`，避免静默返回假数据。
    """

    #: §4.4 数据源序号（1–12）
    source_index: int = 0
    #: 注册名（唯一）
    name: str = "adapter"
    #: 中文标题
    title: str = ""
    #: 采集协议/组件
    protocols: list[str] = []
    components: list[str] = []
    #: 核心提取字段（§4.4 表格）
    core_fields: list[str] = []
    #: 主要用途
    purpose: str = ""
    #: 设计章节引用
    design_ref: str = "§4.4"
    #: 默认事件类型
    default_event_type: EventType = EventType.PASSIVE_FLOW
    #: 默认主题
    default_topic: str = "aegis.raw.ingest"

    #: 是否具备真实增量采集能力（置 True 必须实现 ``fetch_batch``）
    supports_polling: bool = False
    #: 游标系统键（同一适配器多系统时区分，默认取适配器名）
    cursor_system: str = ""

    def __init__(self, *, enabled: bool = True, config: Json | None = None) -> None:
        self.enabled = enabled
        self.config = config or {}
        self.breaker = CircuitBreaker()
        self.status = AdapterStatus(name=self.name)
        self._connected = False
        self._cursor_store: CursorStore | None = None
        self._pending_cursor: Cursor | None = None

    # -- 生命周期 ---------------------------------------------------------------------
    def connect(self) -> None:
        """建立连接（真实实现：syslog 监听 / SNMP 会话 / API 客户端）。"""

        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    @property
    def connected(self) -> bool:
        return self._connected

    def health_check(self) -> AdapterStatus:
        """健康检查（默认：未连接即 UNKNOWN，熔断开启即 DOWN）。"""

        if self.breaker.is_open:
            self.status.health = AdapterHealth.DOWN
            self.status.circuit_open = True
        elif self._connected:
            self.status.health = AdapterHealth.HEALTHY
            self.status.circuit_open = False
        else:
            self.status.health = AdapterHealth.UNKNOWN
        return self.status

    # -- 增量游标 ---------------------------------------------------------------------
    def attach_cursor_store(self, store: CursorStore) -> None:
        """绑定持久化游标存储（PollingRunner 编排推进）。"""

        self._cursor_store = store

    @property
    def cursor_store(self) -> CursorStore | None:
        return self._cursor_store

    def fetch_batch(self, cursor: Cursor | None, limit: int) -> tuple[list[Json], Cursor | None]:
        """拉取一批原始记录并给出**建议的下一个游标**（None=不推进）。

        真实连接点（§4.6）：子类实现具体协议（REST 分页 / TAXII added_after /
        SNMP GETBULK / DB CDC）。仅有解析契约的适配器不得实现本方法。
        """

        raise NotImplementedCapabilityError(f"{self.name}.fetch_batch", self.design_ref)

    def pending_cursor(self) -> Cursor | None:
        """上一次 :meth:`poll` 产生的待提交游标（由 PollingRunner 在成功后保存）。"""

        return self._pending_cursor

    # -- 采集 -------------------------------------------------------------------------
    def poll(self, *, cursor: Cursor | None = None, since: datetime | None = None, limit: int = 1000) -> Iterator[RawRecord]:
        """主动拉取（API/SNMP/DB CDC）。

        具备真实连接（``supports_polling``）时：熔断护栏 → ``fetch_batch(cursor, limit)``
        → 封装 `RawRecord`，游标暂存于 ``pending_cursor()``，**由 PollingRunner 在解析与
        发布成功后提交**。仅有解析契约的适配器保持抛 `NotImplementedCapabilityError`。
        """

        self._pending_cursor = None
        if not self.supports_polling:
            raise NotImplementedCapabilityError(f"{self.name}.poll", self.design_ref)
        self.breaker.guard()
        started = time.perf_counter()
        try:
            raw_batch, next_cursor = self.fetch_batch(cursor, limit)
            if not isinstance(raw_batch, list):
                raise AdapterError(f"{self.name}.fetch_batch 必须返回 list[dict]，实际 {type(raw_batch).__name__}")
            if next_cursor is not None and not isinstance(next_cursor, Cursor):
                raise AdapterError(f"{self.name}.fetch_batch 返回的游标必须是 Cursor 或 None")
            batch_id = f"poll-{self.name}-{int(started * 1000)}"
            self._pending_cursor = next_cursor
            self.breaker.record_success()
            self.status.records_in += len(raw_batch)
            self.status.last_success_at = utcnow()
            self.status.latency_ms_avg = round(
                ((max(self.status.records_in - 1, 0)) * self.status.latency_ms_avg
                 + (time.perf_counter() - started) * 1000) / max(self.status.records_in, 1),
                3,
            )
            for item in raw_batch:
                if not isinstance(item, dict):
                    raise AdapterError(f"{self.name}.fetch_batch 记录必须是 JSON 对象，实际 {type(item).__name__}")
                yield RawRecord(source=self.name, payload=item, batch_id=batch_id)
        except Exception as exc:
            self.breaker.record_failure()
            self.status.last_error = str(exc)
            if isinstance(exc, (AdapterError, ConfigurationError)):
                raise  # 配置错误保持原类型（500 语义），不伪装成连接失败
            raise AdapterError(f"适配器拉取失败: {self.name} ({exc})") from exc

    def receive(self, raw: Json, *, batch_id: str | None = None) -> RawRecord:
        """被动接收（syslog/webhook/Kafka 消费）入口，统一封装为 RawRecord。"""

        return RawRecord(source=self.name, payload=raw, batch_id=batch_id)

    @abstractmethod
    def parse(self, record: RawRecord) -> list[Event]:
        """把原始记录解析为平台事件（子类实现）。"""

    # -- 工具 -------------------------------------------------------------------------
    def make_event(
        self,
        record: RawRecord,
        event_type: EventType | None = None,
        payload: Json | None = None,
        *,
        key: str | None = None,
        topic: str | None = None,
        taint: TaintTag = UNTRUSTED,
    ) -> Event:
        return Event(
            topic=topic or self.default_topic,
            event_type=event_type or self.default_event_type,
            key=key,
            payload=payload if payload is not None else dict(record.payload),
            source=self.name,
            taint=taint,
        )

    def describe(self) -> dict[str, Any]:
        return {
            "source_index": self.source_index,
            "name": self.name,
            "title": self.title,
            "protocols": list(self.protocols),
            "components": list(self.components),
            "core_fields": list(self.core_fields),
            "purpose": self.purpose,
            "design_ref": self.design_ref,
            "enabled": self.enabled,
            "health": self.status.health.value,
        }

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{type(self).__name__} #{self.source_index} {self.name}>"


def parse_many(adapter: SourceAdapter, records: Iterable[RawRecord]) -> list[Event]:
    """批量解析便捷函数（带熔断与状态统计）。"""

    events: list[Event] = []
    for record in records:
        adapter.breaker.guard()
        started = time.perf_counter()
        try:
            parsed = adapter.parse(record)
        except Exception as exc:
            adapter.breaker.record_failure()
            adapter.status.last_error = str(exc)
            raise AdapterError(f"适配器解析失败: {adapter.name} ({exc})") from exc
        adapter.breaker.record_success()
        adapter.status.records_in += 1
        adapter.status.events_out += len(parsed)
        adapter.status.last_success_at = utcnow()
        latency = (time.perf_counter() - started) * 1000
        n = adapter.status.records_in
        adapter.status.latency_ms_avg = round(((n - 1) * adapter.status.latency_ms_avg + latency) / n, 3)
        events.extend(parsed)
    return events


class PollingRunner:
    """增量轮询编排（§4.6）：拉取 → 解析 → 发布 → **全部成功后**推进游标。

    at-least-once：任一环节失败都不推进游标，下次重拉同一窗口；重复记录由下游
    质量稽核去重。游标回退（重放）需显式 ``reset_cursor``。
    """

    def __init__(self, adapter: SourceAdapter, store: CursorStore, *, ingest=None) -> None:
        if not adapter.supports_polling:
            raise ValueError(f"{adapter.name} 不具备轮询能力（supports_polling=False）")
        self.adapter = adapter
        self.store = store
        self.ingest = ingest
        adapter.attach_cursor_store(store)

    def cursor(self) -> Cursor | None:
        return self.store.load(self.adapter.name, self.adapter.cursor_system)

    def reset_cursor(self) -> None:
        self.store.delete(self.adapter.name, self.adapter.cursor_system)

    def run_once(self, *, limit: int = 1000) -> dict[str, Any]:
        """执行一轮：返回 {records, events, cursor_advanced, cursor}。"""

        started = time.perf_counter()
        cursor_before = self.cursor()
        records = list(self.adapter.poll(cursor=cursor_before, limit=limit))
        events = parse_many(self.adapter, records) if records else []
        if self.ingest is not None and records:
            self.ingest(self.adapter, records)
        next_cursor = self.adapter.pending_cursor()
        advanced = False
        if next_cursor is not None:
            advanced = self.store.save(next_cursor)
        return {
            "records": len(records),
            "events": len(events),
            "cursor_advanced": advanced,
            "cursor": self.cursor(),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        }