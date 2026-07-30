"""SOQL guard: allow single SELECTs, reject everything that could write or over-read."""

import pytest

from orgintel.analysis.soql_guard import SoqlRejected, guard_soql


@pytest.mark.parametrize("q", [
    "SELECT Id, Name FROM Account",
    "SELECT Id FROM Account WHERE IsDeleted = false",
    "SELECT Account.Name FROM Contact",
    "SELECT Id, (SELECT Id FROM Contacts) FROM Account",
])
def test_valid_selects_pass(q: str) -> None:
    normalized, cap = guard_soql(q, max_rows=200)
    assert normalized.upper().startswith("SELECT")
    assert cap == 200


@pytest.mark.parametrize("q", [
    "DELETE FROM Account",
    "UPDATE Account SET Name = 'x'",
    "INSERT INTO Account (Name) VALUES ('x')",
    "SELECT Id FROM Account; DROP TABLE Account",
    "SELECT * FROM Account",
    "SELECT Id FROM Account FOR UPDATE",
    "",
])
def test_dangerous_or_empty_rejected(q: str) -> None:
    with pytest.raises(SoqlRejected):
        guard_soql(q)


def test_limit_is_clamped_to_cap() -> None:
    normalized, cap = guard_soql("SELECT Id FROM Account LIMIT 100000", max_rows=200)
    assert "LIMIT 200" in normalized.upper()
    assert cap == 200


def test_missing_limit_gets_one() -> None:
    normalized, _ = guard_soql("SELECT Id FROM Account", max_rows=50)
    assert "LIMIT 50" in normalized.upper()


def test_rejection_message_is_instructive() -> None:
    with pytest.raises(SoqlRejected) as exc:
        guard_soql("DELETE FROM Account")
    assert "permission_diff" in str(exc.value)
