"""MCP 工具协议层（设计方案 §6.3：全平台能力统一 MCP Tool Server 化）。"""

from campus_aegis.agents.mcp.registry import McpToolRegistry, ToolCallResult, build_tool_registry
from campus_aegis.agents.mcp.spec import McpToolSpec
from campus_aegis.agents.mcp.spec import RiskLevel as ToolRiskLevel

__all__ = ["McpToolRegistry", "McpToolSpec", "ToolCallResult", "ToolRiskLevel", "build_tool_registry"]