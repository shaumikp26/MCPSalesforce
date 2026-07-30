"""The agentic tool loop. Owns the transcript; the LLM only produces the next turn and the
bridge only executes tools. Capped turn count so a confused model can't spin forever
(DESIGN §5: cap tool calls per turn / per task)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from mcp.server.fastmcp import FastMCP

from .mcp_bridge import anthropic_tool_schemas, dispatch
from .model import LLM, Turn


@dataclass
class AgentRun:
    final_text: str
    tool_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    turns: int = 0
    hit_turn_cap: bool = False
    messages: list[dict[str, Any]] = field(default_factory=list)


def _assistant_content(turn: Turn) -> Any:
    if turn.raw_content is not None:
        return turn.raw_content
    content: list[dict[str, Any]] = []
    if turn.text:
        content.append({"type": "text", "text": turn.text})
    for tc in turn.tool_calls:
        content.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.input})
    return content


async def run_agent(
    llm: LLM, mcp: FastMCP, system: str, task: str, *, max_turns: int = 12
) -> AgentRun:
    tools = await anthropic_tool_schemas(mcp)
    messages: list[dict[str, Any]] = [{"role": "user", "content": task}]
    run = AgentRun(final_text="", messages=messages)

    for _ in range(max_turns):
        turn = llm.complete(system, messages, tools)
        run.turns += 1
        messages.append({"role": "assistant", "content": _assistant_content(turn)})
        if turn.text:
            run.final_text = turn.text
        if not turn.tool_calls:
            return run  # model is done

        results: list[dict[str, Any]] = []
        for tc in turn.tool_calls:
            run.tool_calls.append((tc.name, tc.input))
            text, is_error = await dispatch(mcp, tc.name, tc.input)
            results.append({
                "type": "tool_result", "tool_use_id": tc.id,
                "content": text, "is_error": is_error,
            })
        messages.append({"role": "user", "content": results})

    run.hit_turn_cap = True
    return run
