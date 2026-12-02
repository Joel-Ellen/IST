"""事件总线抽象（设计方案 §4.2 L2 / §6.2 消息总线）。

- `InMemoryEventBus`：进程内实现，框架阶段默认，支撑单机联调与测试；
- `KafkaEventBus`：生产事件通道：确认投递、手动提交 offset 与持久化消费回执；
- `NatsCommandBus`：生产低延迟指令通道（Core NATS 快路径下发 + ack 确认），
  实现见 `campus_aegis.platform.nats_bus`；事件通道仍由 Kafka 承担持久化。

双总线接线：`build_event_bus()` 构造事件通道，`build_command_bus()` 按
`bus.command_backend` 构造独立指令通道（`none` 表示指令复用事件总线）。
"""

from __future__ import annotations

import threading
from collections import defaultdict, deque

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import EventBusError
from campus_aegis.core.events import Event
from campus_aegis.core.logging import get_logger
from campus_aegis.platform.event_bus_base import EventBus, Subscriber
from campus_aegis.platform.kafka_bus import KafkaEventBus
from campus_aegis.platform.nats_bus import NatsCommandBus

logger = get_logger(__name__)

class InMemoryEventBus(EventBus):
    """进程内同步事件总线（默认实现，线程安全）。

    说明：同步派发便于测试与单机联调；生产由 Kafka 承担异步解耦与持久化。
    """

    backend = "memory"

    def __init__(self, *, history_size: int = 500) -> None:
        self._handlers: dict[str, list[Subscriber]] = defaultdict(list)
        self._lock = threading.RLock()
        self._published = 0
        self._delivered = 0
        self._failed = 0
        self._history: deque[Event] = deque(maxlen=history_size)

    def publish(self, event: Event) -> None:
        with self._lock:
            self._published += 1
            self._history.append(event)
            handlers = list(self._handlers.get(event.topic, []))
            handlers += list(self._handlers.get("*", []))
        for handler in handlers:
            try:
                handler(event)
                with self._lock:
                    self._delivered += 1
            except Exception as exc:  # 订阅方异常不得影响其他订阅方
                with self._lock:
                    self._failed += 1
                logger.exception("事件处理失败 topic=%s type=%s err=%s", event.topic, event.event_type, exc)

    def subscribe(self, topic: str, handler: Subscriber) -> None:
        with self._lock:
            self._handlers[topic].append(handler)

    def start(self) -> None:
        logger.info("InMemoryEventBus started")

    def stop(self) -> None:
        with self._lock:
            self._handlers.clear()
        logger.info("InMemoryEventBus stopped")

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "backend": 0,
                "published": self._published,
                "delivered": self._delivered,
                "failed": self._failed,
                "topics": len(self._handlers),
            }

    def history(self, topic: str | None = None, limit: int = 50) -> list[Event]:
        with self._lock:
            events = list(self._history)
        if topic:
            events = [e for e in events if e.topic == topic]
        return events[-limit:]


def build_event_bus(settings: Settings) -> EventBus:
    """按配置构造事件总线。"""

    backend = settings.bus.backend
    if backend == "memory":
        return InMemoryEventBus()
    if backend == "kafka":
        return KafkaEventBus(settings)
    if backend == "nats":
        return NatsCommandBus(settings)
    raise EventBusError(f"未知事件总线后端: {backend}")


def build_command_bus(settings: Settings) -> EventBus | None:
    """按 `bus.command_backend` 构造独立指令通道（§6.2）。

    - ``none``：不建独立指令通道，指令复用 `event_bus`；
    - ``memory``：进程内指令通道（联调 / 测试）；
    - ``nats``：Core NATS 低延迟指令通道（快路径下发）。
    """

    backend = settings.bus.command_backend
    if backend == "none":
        return None
    if backend == "memory":
        return InMemoryEventBus()
    if backend == "nats":
        return NatsCommandBus(settings)
    raise EventBusError(f"未知指令总线后端: {backend}")