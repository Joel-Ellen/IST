"""核心基础设施：配置、常量、错误、事件、ID、日志、指标、插件注册表。"""

from campus_aegis.core.config import Settings, load_settings
from campus_aegis.core.errors import CampusAegisError, ConfigurationError
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.core.ids import build_device_uuid, idempotency_key, new_task_id, new_trace_id
from campus_aegis.core.plugin import Registry

__all__ = [
    "Settings",
    "load_settings",
    "CampusAegisError",
    "ConfigurationError",
    "Event",
    "EventType",
    "EventBusTopic",
    "build_device_uuid",
    "idempotency_key",
    "new_task_id",
    "new_trace_id",
    "Registry",
]