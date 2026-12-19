"""Minimal, self-contained MCP protocol implementation.

This package intentionally implements only the subset of the Model Context
Protocol that the scanner and the lab need (``initialize``, ``tools/list``,
``resources/list``, ``prompts/list``, ``resources/read``, ``tools/call``) so
that MCP Sentinel has no hard dependency on any particular MCP SDK and the
lab targets are fully reproducible.
"""

from mcp_sentinel.mcp.types import (
    MCPError,
    Prompt,
    Resource,
    ServerInfo,
    Tool,
)

__all__ = ["MCPError", "Prompt", "Resource", "ServerInfo", "Tool"]
