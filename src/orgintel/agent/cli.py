"""`orgintel-agent "<task>"` — run the agent against the orgintel tools with Claude Opus 5.

Requires the optional `anthropic` dependency and a resolvable Anthropic credential. This
is the only entry point that makes billable API calls; the loop, bridge, and judge are all
exercisable without it via a scripted model.
"""

from __future__ import annotations

import argparse
import asyncio

from ..server import mcp
from .loop import run_agent
from .model import ClaudeLLM
from .prompts import SYSTEM


async def _run(task: str, model: str, max_turns: int) -> str:
    llm = ClaudeLLM(model=model)
    result = await run_agent(llm, mcp, SYSTEM, task, max_turns=max_turns)
    return result.final_text


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="orgintel-agent",
        description="Drive the orgintel tools with an Anthropic model (billable).",
    )
    parser.add_argument("task", help="what to do, e.g. 'snapshot appfoliosteph then propose'")
    parser.add_argument("--model", default="claude-opus-5")
    parser.add_argument("--max-turns", type=int, default=12)
    args = parser.parse_args()
    print(asyncio.run(_run(args.task, args.model, args.max_turns)))


if __name__ == "__main__":
    main()
