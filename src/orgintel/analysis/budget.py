"""Token-budget estimation and truncation helper (DESIGN §3.1). Pure functions.

The estimate is deliberately crude — a ~4-chars-per-token heuristic over the serialized
payload. Precision isn't the point; a structural forcing function that makes every tool
disclose truncation and how to narrow is."""

from __future__ import annotations

_CHARS_PER_TOKEN = 4
DEFAULT_TOKEN_BUDGET = 2000


def est_tokens(text: str) -> int:
    return max(1, len(text) // _CHARS_PER_TOKEN)


def fits(text: str, budget: int = DEFAULT_TOKEN_BUDGET) -> bool:
    return est_tokens(text) <= budget
