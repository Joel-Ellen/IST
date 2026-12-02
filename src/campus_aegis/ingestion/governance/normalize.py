"""ECS 标准化（设计方案 §4.2 L2：ECS 标准化 / §9 存储）。

框架阶段：把各适配器的原始字段映射到 ECS 风格键（`@timestamp`/`event.*`/`source.*`/`destination.*`），
并保留原始载荷于 `raw` 以便回放与取证。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.events import Event, EventType
from campus_aegis.core.timeutils import to_iso

ECS_VERSION = "8.11"

#: 事件类型 → ECS event.category / event.kind
EVENT_CATEGORY: dict[EventType, tuple[list[str], str]] = {
    EventType.PASSIVE_FLOW: (["network"], "event"),
    EventType.ACTIVE_SCAN_RESULT: (["network", "discovery"], "event"),
    EventType.TOPOLOGY_CHANGE: (["network", "configuration"], "change"),
    EventType.IDENTITY_BINDING: (["iam", "authentication"], "event"),
    EventType.PHYSICAL_EVENT: (["physical", "access_control"], "event"),
    EventType.ICS_EVENT: (["ics", "industrial"], "event"),
    EventType.FINGERPRINT_RESULT: (["network", "discovery"], "info"),
    EventType.SHADOW_CANDIDATE: (["network", "discovery"], "info"),
    EventType.ASSET_UPSERT: (["configuration"], "change"),
    EventType.VULNERABILITY_FOUND: (["vulnerability"], "info"),
    EventType.RISK_SCORED: (["vulnerability", "risk"], "info"),
    EventType.ALERT: (["intrusion_detection", "security"], "alert"),
    EventType.INCIDENT: (["security"], "alert"),
    EventType.ATTACK_CHAIN_CORRELATED: (["security", "threat_intel"], "alert"),
    EventType.TASK_STATE_CHANGED: (["process"], "event"),
    EventType.TOOL_INVOKED: (["process", "agent"], "event"),
    EventType.LLM_CALL: (["process", "model"], "event"),
    EventType.RESPONSE_ACTION: (["network", "configuration", "iam"], "action"),
    EventType.RESPONSE_ROLLBACK: (["configuration"], "action"),
    EventType.APPROVAL_REQUESTED: (["iam"], "event"),
    EventType.APPROVAL_DECIDED: (["iam"], "event"),
    EventType.AUDIT_RECORD: (["process"], "info"),
    EventType.METRIC: (["metrics"], "metric"),
}

#: 原始字段别名 → ECS 规范字段
FIELD_ALIASES: dict[str, str] = {
    "src_ip": "source.ip",
    "srcip": "source.ip",
    "source_ip": "source.ip",
    "dst_ip": "destination.ip",
    "dstip": "destination.ip",
    "dest_ip": "destination.ip",
    "src_port": "source.port",
    "dst_port": "destination.port",
    "proto": "network.transport",
    "protocol": "network.transport",
    "mac": "source.mac",
    "src_mac": "source.mac",
    "dst_mac": "destination.mac",
    "hostname": "host.name",
    "host": "host.name",
    "user": "user.name",
    "username": "user.name",
    "account": "user.name",
    "ts": "@timestamp",
    "timestamp": "@timestamp",
    "time": "@timestamp",
    "rule_id": "rule.id",
    "signature_id": "rule.id",
    "cve": "vulnerability.id",
    "room": "physical.room",
    "building": "physical.building",
    "device_uuid": "campusaegis.device_uuid",
}


class EcsNormalizer:
    """ECS 标准化器（无状态、幂等）。"""

    def normalize(self, event: Event) -> dict[str, Any]:
        """把事件载荷映射为 ECS 风格字典（保留 `raw`）。"""

        payload = dict(event.payload)
        out: dict[str, Any] = {"raw": payload}
        for key, value in payload.items():
            target = FIELD_ALIASES.get(key, key)
            _set_path(out, target, value)
        categories, kind = EVENT_CATEGORY.get(event.event_type, (["event"], "event"))
        _set_path(out, "event.category", categories)
        _set_path(out, "event.kind", kind)
        _set_path(out, "event.type", event.event_type.value)
        _set_path(out, "event.dataset", event.source)
        _set_path(out, "event.module", "campus_aegis")
        if event.trace_id:
            _set_path(out, "event.trace_id", event.trace_id)
        out.setdefault("@timestamp", to_iso(event.occurred_at))
        out["ecs"] = {"version": ECS_VERSION}
        return out


def _set_path(target: dict[str, Any], path: str, value: Any) -> None:
    """按点号路径写入嵌套字典（不覆盖已有值）。"""

    parts = path.split(".")
    cursor = target
    for part in parts[:-1]:
        nxt = cursor.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cursor[part] = nxt
        cursor = nxt
    cursor.setdefault(parts[-1], value)