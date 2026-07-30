"""Response-side PII redaction for soql_query (DESIGN §2.7). A clean store is worthless
if the passthrough query tool ships names/emails into the model's context — and in P4
that context goes to an external API. This masks identifier columns in the result set.

Pure function: takes column names + rows, returns masked rows + which columns were hit.
"""

from __future__ import annotations

# Matched case-insensitively against the *unqualified* column name.
_IDENTIFIER_COLUMNS: frozenset[str] = frozenset(
    {
        "name", "firstname", "lastname", "middlename", "suffix",
        "email", "username", "alias", "communitynickname",
        "phone", "mobilephone", "homephone", "otherphone", "fax",
        "street", "mailingstreet", "otherstreet",
    }
)


def _unqualify(column: str) -> str:
    return column.rsplit(".", 1)[-1].lower()


def redact_rows(
    columns: list[str],
    rows: list[list[str | None]],
    *,
    extra_columns: frozenset[str] = frozenset(),
) -> tuple[list[list[str | None]], list[str]]:
    """Mask identifier columns to '<redacted:Col>'. ``extra_columns`` lets the caller
    add e.g. catalog-flagged encrypted fields. Returns (masked_rows, redacted_names)."""
    targets = _IDENTIFIER_COLUMNS | {c.lower() for c in extra_columns}
    hit_idx = [i for i, c in enumerate(columns) if _unqualify(c) in targets]
    if not hit_idx:
        return rows, []

    hit_set = set(hit_idx)
    masked = [
        [
            f"<redacted:{columns[i]}>" if (i in hit_set and val is not None) else val
            for i, val in enumerate(row)
        ]
        for row in rows
    ]
    return masked, [columns[i] for i in hit_idx]
