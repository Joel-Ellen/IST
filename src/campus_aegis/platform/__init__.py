"""平台运行时装配层：事件总线、服务容器、应用引导。"""

from campus_aegis.platform.app import PlatformApp
from campus_aegis.platform.bus import EventBus, InMemoryEventBus, build_event_bus
from campus_aegis.platform.container import ServiceContainer, build_container

__all__ = [
    "EventBus",
    "InMemoryEventBus",
    "build_event_bus",
    "ServiceContainer",
    "build_container",
    "PlatformApp",
]