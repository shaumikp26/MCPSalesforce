"""SOQL read-only guard for soql_query (DESIGN §3.7). Pure function — parses with
sqlglot, allows exactly one SELECT, rejects DML/DDL, FOR UPDATE, and star selects.

Error text is prompt engineering: a rejection tells the model what to do instead, not
just what went wrong.
"""

from __future__ import annotations

import re

import sqlglot
from sqlglot import expressions as exp

_MAX_ROWS_HARD_CAP = 200

# Belt-and-suspenders keyword scan in case a dialect quirk slips past the AST check.
_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|upsert|merge|undelete|create|alter|drop)\b",
    re.IGNORECASE,
)

_REDIRECT = "To inspect permissions use snapshot_org then permission_diff."


class SoqlRejected(ValueError):
    """The query is not a safe single read. Message is caller-facing guidance."""


def guard_soql(query: str, *, max_rows: int = _MAX_ROWS_HARD_CAP) -> tuple[str, int]:
    """Validate and normalize. Returns (normalized_query, effective_max_rows).

    Raises SoqlRejected with instructive text on any violation.
    """
    stripped = query.strip().rstrip(";").strip()
    if not stripped:
        raise SoqlRejected("empty query.")

    if ";" in stripped:
        raise SoqlRejected(f"multiple statements are not allowed. {_REDIRECT}")

    if _FORBIDDEN.search(stripped):
        raise SoqlRejected(f"soql_query rejected: DML/DDL not permitted. {_REDIRECT}")

    # sqlglot has no SOQL dialect; the default parser handles SELECT well enough for a
    # safety guard. A parse failure on exotic-but-valid SOQL yields a safe false
    # rejection, never an unsafe pass.
    try:
        statements = sqlglot.parse(stripped)
    except Exception as exc:
        raise SoqlRejected(f"could not parse SOQL: {exc}. {_REDIRECT}") from exc

    if len(statements) != 1 or statements[0] is None:
        raise SoqlRejected(f"exactly one SELECT statement is required. {_REDIRECT}")

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise SoqlRejected(f"only SELECT queries are allowed. {_REDIRECT}")

    if stmt.args.get("locks"):
        raise SoqlRejected("FOR UPDATE is not permitted (it takes row locks).")

    # Reject a bare `SELECT *` with no explicit field list.
    projections = stmt.expressions
    if any(isinstance(p, exp.Star) for p in projections):
        raise SoqlRejected(
            "SELECT * is not supported by SOQL; name the fields explicitly."
        )

    effective = min(max_rows, _MAX_ROWS_HARD_CAP)

    # Enforce a LIMIT no larger than the cap.
    limit = stmt.args.get("limit")
    current = None
    if limit is not None and isinstance(limit.expression, exp.Literal):
        current = int(limit.expression.name)
    if current is None or current > effective:
        stmt.set("limit", exp.Limit(expression=exp.Literal.number(effective)))

    normalized = stmt.sql()
    return normalized, effective
