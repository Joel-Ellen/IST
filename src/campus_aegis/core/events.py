"""事件模型与主题常量（设计方案 §4.2 L2 / §4.3 两条闭环数据流）。

框架阶段仅定义契约；投递由 `campus_aegis.platform.bus` 负责（内存 / Kafka / NATS）。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import TRUSTED, Json, TaintTag


class EventBusTopic(str, Enum):
    """事件总线主题（§4.2 / §6.2 消息总线；附录 B checkpoint topic）。"""

    RAW_INGEST = "aegis.raw.ingest"
    ASSET_CHANGED = "aegis.asset.changed"
    SHADOW_CANDIDATE = "aegis.asset.shadow_candidate"
    GRAPH_CDC = "aegis.graph.cdc"
    RISK_ASSESSED = "aegis.risk.assessed"
    ALERT_DETECTED = "aegis.detection.alert"
    INCIDENT_OPENED = "aegis.detection.incident"
    ATTACK_CHAIN = "aegis.detection.attack_chain"
    TASK_CREATED = "aegis.task.created"
    TASK_CHECKPOINTS = "task-checkpoints"
    RESPONSE_DISPATCHED = "aegis.response.dispatched"
    RESPONSE_VERIFIED = "aegis.response.verified"
    TRUST_SCORE_UPDATED = "aegis.zerotrust.tscore"
    AUDIT_APPEND = "aegis.audit.append"
    METRIC_POINT = "aegis.metric.point"
    COMMAND_LOW_LATENCY = "aegis.cmd"  # NATS 低延迟指令通道


class EventType(str, Enum):
    """事件类型（用于路由与打点）。"""

    PASSIVE_FLOW = "passive_flow"
    ACTIVE_SCAN_RESULT = "active_scan_result"
    TOPOLOGY_CHANGE = "topology_change"
    IDENTITY_BINDING = "identity_binding"
    PHYSICAL_EVENT = "physical_event"  # 门禁/视频等物理域事件（§4.4 #9/#8）
    ICS_EVENT = "ics_event"  # 实验室物联与工控（§4.4 #10）
    FINGERPRINT_RESULT = "fingerprint_result"
    SHADOW_CANDIDATE = "shadow_candidate"
    ASSET_UPSERT = "asset_upsert"
    VULNERABILITY_FOUND = "vulnerability_found"
    RISK_SCORED = "risk_scored"
    ALERT = "alert"
    INCIDENT = "incident"
    ATTACK_CHAIN_CORRELATED = "attack_chain_correlated"
    TASK_STATE_CHANGED = "task_state_changed"
    TOOL_INVOKED = "tool_invoked"
    LLM_CALL = "llm_call"
    RESPONSE_ACTION = "response_action"
    RESPONSE_ROLLBACK = "response_rollback"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECIDED = "approval_decided"
    AUDIT_RECORD = "audit_record"
    METRIC = "metric"


class Event(BaseModel):
    """统一事件信封。

    Attributes:
        event_id: 事件唯一 ID。
        topic: 目标主题（`EventBusTopic`）。
        event_type: 事件类型（`EventType`）。
        key: 分区键，通常为 device_uuid / asset_id / incident_id（保证同实体有序）。
        payload: 业务载荷。
        trace_id: 全链路追踪 ID（§7.3）。
        source: 产生方（适配器名 / 智能体角色 / 引擎名）。
        taint: 污点标记；外部原始内容置为 untrusted（§6.3）。
        schema_version: 载荷 schema 版本，便于灰度与回放。
    """

    model_config = ConfigDict(extra="allow", frozen=False)

    event_id: str = Field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:16]}")
    topic: str
    event_type: EventType
    key: str | None = None
    payload: Json = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=utcnow)
    trace_id: str | None = None
    source: str = "unknown"
    taint: TaintTag = TRUSTED
    schema_version: str = "v1"
    headers: dict[str, Any] = Field(default_factory=dict)

    def is_untrusted(self) -> bool:
        return self.taint != TRUSTED


def make_event(
    topic: EventBusTopic | str,
    event_type: EventType | str,
    payload: Json | None = None,
    *,
    key: str | None = None,
    source: str = "unknown",
    trace_id: str | None = None,
    taint: TaintTag = TRUSTED,
) -> Event:
    """构造事件的便捷函数。"""

    return Event(
        topic=topic.value if isinstance(topic, EventBusTopic) else topic,
        event_type=EventType(event_type) if isinstance(event_type, str) else event_type,
        payload=payload or {},
        key=key,
        source=source,
        trace_id=trace_id,
        taint=taint,
    )