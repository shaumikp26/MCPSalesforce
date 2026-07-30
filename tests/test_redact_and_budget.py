"""PII redaction (§2.7) and the Budget truncation-is-actionable invariant (§3.1)."""

import pytest
from pydantic import ValidationError

from orgintel.analysis.redact import redact_rows
from orgintel.models import Budget


def test_identifier_columns_masked() -> None:
    cols = ["Id", "Name", "Email", "Company"]
    rows = [["001", "Jane Doe", "jane@x.com", "Acme"]]
    masked, hit = redact_rows(cols, rows)
    assert hit == ["Name", "Email"]
    assert masked[0] == ["001", "<redacted:Name>", "<redacted:Email>", "Acme"]


def test_qualified_identifier_columns_masked() -> None:
    cols = ["Id", "Owner.Name"]
    rows = [["001", "Jane"]]
    masked, hit = redact_rows(cols, rows)
    assert hit == ["Owner.Name"]
    assert masked[0][1] == "<redacted:Owner.Name>"


def test_no_identifiers_is_passthrough() -> None:
    cols = ["Id", "AnnualRevenue"]
    rows = [["001", "500"]]
    masked, hit = redact_rows(cols, rows)
    assert hit == []
    assert masked == rows


def test_null_values_not_masked() -> None:
    masked, _ = redact_rows(["Name"], [[None]])
    assert masked[0][0] is None


def test_budget_rejects_silent_truncation() -> None:
    with pytest.raises(ValidationError):
        Budget(truncated=True, shown=50, total=400, est_tokens=1500, narrow_with=None)


def test_budget_allows_disclosed_truncation() -> None:
    b = Budget(truncated=True, shown=50, total=400, est_tokens=1500,
               narrow_with="filter by license")
    assert b.narrow_with


def test_budget_rejects_shown_gt_total() -> None:
    with pytest.raises(ValidationError):
        Budget(shown=10, total=5, est_tokens=100)
