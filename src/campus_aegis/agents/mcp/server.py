"""MCP Tool Server（设计方案 §6.3：参考 HexStrike AI MCP 范式）。

生产形态：以 stdio / SSE 暴露 MCP 协议，供平台内智能体与外部 Agent（人能用、智能体也能用）调用；
工具沙箱容器执行、出口受控。框架阶段提供协议骨架与 manifest 输出，实际 MCP SDK 对接为占位。
"""

from __future__ import annotations

import json
from typing import Any

from campus_aegis.agents.mcp.registry import McpToolRegistry
from campus_aegis.agents.mcp.spec import ToolContext
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)


class McpToolServer:
    """MCP 服务端（JSON-RPC 消息处理骨架）。"""

    def __init__(self, registry: McpToolRegistry, *, name: str = "campus-aegis-mcp", version: str = "0.1.0") -> None:
        self.registry = registry
        self.name = name
        self.version = version

    def handle(self, message: dict[str, Any]) -> dict[str, Any]:
        """处理单条 JSON-RPC 消息（initialize / tools/list / tools/call）。"""

        method = message.get("method")
        request_id = message.get("id")
        params = message.get("params") or {}
        if method == "initialize":
            return self._result(request_id, {"serverInfo": {"name": self.name, "version": self.version}, "capabilities": {"tools": {}}})
        if method == "tools/list":
            return self._result(request_id, {"tools": self.registry.mcp_manifest(self.name, self.version)["tools"]})
        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            context = ToolContext(
                role=params.get("role"),
                task_id=params.get("task_id"),
                trace_id=params.get("trace_id"),
                idempotency_key=params.get("idempotency_key"),
                dry_run=bool(params.get("dry_run", False)),
            )
            result = self.registry.simulate(name, args, context) if context.dry_run else self.registry.call(name, args, context)
            return self._result(request_id, result.to_json_dict())
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"未知方法: {method}"}}

    @staticmethod
    def _result(request_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": payload}

    def serve_stdio(self) -> None:
        """以 stdio 方式提供服务（占位）。

        TODO(§6.3): 接 MCP Python SDK（stdio/SSE transport），并加入速率限制与出口管控。
        """

        raise NotImplementedCapabilityError("McpToolServer.serve_stdio", "§6.3 MCP 工具注册表")

    def manifest_json(self) -> str:
        return json.dumps(self.registry.mcp_manifest(self.name, self.version), ensure_ascii=False, indent=2)