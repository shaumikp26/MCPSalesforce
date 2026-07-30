"""P4 agent: an MCP client that drives the orgintel tools via the Anthropic API.

The model orchestrates and narrates; the tools compute and verify. The LLM is behind a
protocol (`agent.model.LLM`) so the loop is testable with a scripted fake — no API key,
no billing. `ClaudeLLM` is the real Anthropic-backed implementation.
"""

from .judge import judge_sensitive_fields
from .loop import AgentRun, run_agent
from .mcp_bridge import anthropic_tool_schemas, dispatch
from .model import LLM, ClaudeLLM, ScriptedLLM, ToolCall, Turn
from .prompts import SYSTEM

__all__ = [
    "LLM",
    "SYSTEM",
    "AgentRun",
    "ClaudeLLM",
    "ScriptedLLM",
    "ToolCall",
    "Turn",
    "anthropic_tool_schemas",
    "dispatch",
    "judge_sensitive_fields",
    "run_agent",
]
