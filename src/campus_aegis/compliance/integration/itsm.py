"""ITSM/OA 工单集成（设计方案 §4.6 / §5.4.3：修复建议派单）。"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.errors import NotImplementedCapabilityError


class ItsmClient:
    """工单客户端（占位）。"""

    def __init__(self, *, endpoint: str = "") -> None:
        self.endpoint = endpoint

    def create_ticket(self, payload: dict[str, Any]) -> dict[str, Any]:
        """TODO(§5.4.3): 风险工单派发（含责任人、期限、修复建议、回滚方案）。"""

        raise NotImplementedCapabilityError("ItsmClient.create_ticket", "§5.4.3 / §4.6 ITSM 派单")

    def update_ticket(self, ticket_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedCapabilityError("ItsmClient.update_ticket", "§4.6 ITSM")

    def link_change_ticket(self, ticket_id: str, entity_id: str) -> dict[str, Any]:
        """TODO(§5.1.3): 变更工单关联（影子资产误报控制）。"""

        raise NotImplementedCapabilityError("ItsmClient.link_change_ticket", "§5.1.3 变更工单关联")