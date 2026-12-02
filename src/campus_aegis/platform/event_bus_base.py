"""Synchronous publication acknowledgement and event subscription contract."""
from abc import ABC, abstractmethod
from collections.abc import Callable

from campus_aegis.core.events import Event

Subscriber = Callable[[Event], None]


class EventBus(ABC):
    backend = "abstract"

    @abstractmethod
    def publish(self, event: Event) -> None: ...

    @abstractmethod
    def subscribe(self, topic: str, handler: Subscriber) -> None: ...

    @abstractmethod
    def start(self) -> None: ...

    @abstractmethod
    def stop(self) -> None: ...

    @abstractmethod
    def stats(self) -> dict[str, int]: ...

    def publish_many(self, events: list[Event]) -> int:
        for event in events:
            self.publish(event)
        return len(events)

    def ready(self) -> bool:
        return True
