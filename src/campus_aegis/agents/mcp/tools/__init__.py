"""MCP 工具目录与处理函数绑定。"""

from campus_aegis.agents.mcp.tools.catalog import TOOL_SPECS, tool_names_referenced_in_configs
from campus_aegis.agents.mcp.tools.handlers import HANDLERS, bind_handlers

__all__ = ["TOOL_SPECS", "tool_names_referenced_in_configs", "HANDLERS", "bind_handlers"]