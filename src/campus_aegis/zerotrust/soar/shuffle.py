"""Shuffle 内核客户端（设计方案 §5.8.2 / §9：SOAR 编排内核）。"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import NotImplementedCapabilityError


class ShuffleClient:
    """Shuffle OpenAPI 客户端（占位）。

    TODO(§5.8.2): 预编译原子剧本同步至 Shuffle workflow；快路径通过低延迟 API 触发，
                  自研动作库以 App 形式注册（含 PacketFence/Cilium/OpenZiti 动作）。
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.zerotrust.shuffle_url

    def list_workflows(self) -> list[dict[str, Any]]:
        raise NotImplementedCapabilityError("ShuffleClient.list_workflows", "§5.8.2 / §9 SOAR")

    def execute(self, workflow_id: str, params: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedCapabilityError("ShuffleClient.execute", "§5.8.2 / §9 SOAR")

    def health(self) -> dict[str, Any]:
        return {"backend": "shuffle", "status": "not_implemented", "base_url": self.base_url}