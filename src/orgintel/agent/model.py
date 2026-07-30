"""The model boundary. The agent loop talks to an `LLM` protocol, never to the Anthropic
SDK directly — so the orchestration is testable with a scripted fake model and no API key
(and therefore no billing). `ClaudeLLM` is the real implementation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass(frozen=True)
class Turn:
    """One assistant turn: any text it produced plus any tool calls it wants run.

    ``raw_content`` carries the provider's native content blocks when available, so the
    loop can replay them verbatim — Opus 5 thinking blocks must round-trip unchanged on
    the same model. It's None for the scripted test double, and the loop reconstructs
    equivalent blocks from ``text`` + ``tool_calls`` in that case.
    """

    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"
    raw_content: Any = None


class LLM(Protocol):
    def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> Turn:
        """Given the running message list and the available tool schemas, return the next
        assistant turn. Implementations append nothing — the caller owns the transcript."""
        ...


class ClaudeLLM:
    """Anthropic-backed LLM. Defaults to Claude Opus 5 with adaptive thinking, per the
    Anthropic API guidance. Constructing it does not call the API; `complete` does.

    Requires the optional `anthropic` dependency (`uv sync --extra agent`) and a
    credential resolvable by the SDK (`ANTHROPIC_API_KEY` or an `ant auth login` profile).
    """

    def __init__(self, model: str = "claude-opus-5", max_tokens: int = 8000):
        import anthropic  # imported lazily so the server/analysis never require it

        self._client = anthropic.Anthropic()
        self._model = model
        self._max_tokens = max_tokens

    def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> Turn:
        # The SDK's messages/tools params are TypedDicts; we build plain dicts in the loop,
        # which the SDK accepts at runtime but mypy can't match to the overloads.
        resp = self._client.messages.create(  # type: ignore[call-overload]
            model=self._model,
            max_tokens=self._max_tokens,
            thinking={"type": "adaptive"},
            system=system,
            tools=tools,
            messages=messages,
        )
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                calls.append(ToolCall(id=block.id, name=block.name, input=dict(block.input)))
        return Turn(
            text="".join(text_parts), tool_calls=calls,
            stop_reason=resp.stop_reason or "end_turn", raw_content=resp.content,
        )


class ScriptedLLM:
    """Test double: returns a pre-scripted sequence of Turns, one per `complete` call.
    Records every (system, messages, tools) it was asked with. No network, no billing."""

    def __init__(self, turns: list[Turn]):
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    def complete(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> Turn:
        self.calls.append({"system": system, "messages": list(messages), "tools": tools})
        if not self._turns:
            return Turn(text="(no more scripted turns)", stop_reason="end_turn")
        return self._turns.pop(0)
