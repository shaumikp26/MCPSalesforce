"""Bridges the orgintel FastMCP server to the agent: exposes its tools as Anthropic tool
schemas and dispatches tool calls back into the server. This is the MCP-client half of the
protocol — the agent consumes the server's advertised tool list and calls tools by name,
in-process (no stdio subprocess needed for the loop to be real).

A failed tool returns its instructive error text as an `is_error` tool result rather than
raising — bad error text is what makes an agent loop, so the server's guidance reaches the
model verbatim (DESIGN: "make tool error messages instructive").
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError


async def anthropic_tool_schemas(mcp: FastMCP) -> list[dict[str, Any]]:
    """Convert the server's MCP tools into Anthropic `tools` definitions."""
    tools = await mcp.list_tools()
    return [
        {
            "name": t.name,
            "description": t.description or "",
            "input_schema": t.inputSchema or {"type": "object", "properties": {}},
        }
        for t in tools
    ]


def _normalize(result: Any) -> str:
    """FastMCP call_tool returns either a dict, or a (content_blocks, structured) tuple,
    or a sequence of content blocks. Reduce any of them to a JSON string for the model."""
    if isinstance(result, dict):
        return json.dumps(result, default=str)
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return json.dumps(result[1], default=str)
    # sequence of content blocks — pull text out
    try:
        texts = [getattr(b, "text", "") for b in result]
        return "".join(t for t in texts if t) or json.dumps(result, default=str)
    except TypeError:
        return json.dumps(result, default=str)


async def dispatch(mcp: FastMCP, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    """Call one tool. Returns (result_text, is_error). Instructive errors are passed
    through as content, not raised."""
    try:
        result = await mcp.call_tool(name, arguments)
    except ToolError as exc:
        return f"tool {name} failed: {exc}", True
    text = _normalize(result)
    # Our tools encode their own validation errors as {"error": "..."} with a fix hint.
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and "error" in parsed:
            return text, True
    except (json.JSONDecodeError, TypeError):
        pass
    return text, False
