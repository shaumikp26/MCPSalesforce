"""The read-only guarantee as a test (DESIGN §5). Every non-allowlisted (method, path)
must raise before a request is sent — including the jobs/ingest vs jobs/query near-miss."""

import pytest

from orgintel.clients.transport import AsyncClient, WriteAttemptError, is_allowed

V = "v60.0"

ALLOWED = [
    ("GET", f"/services/data/{V}/query"),
    ("GET", f"/services/data/{V}/query/01g5000000abcdefAAA-2000"),
    ("GET", f"/services/data/{V}/sobjects/Account/describe"),
    ("GET", f"/services/data/{V}/limits"),
    ("POST", f"/services/data/{V}/jobs/query"),
    ("GET", f"/services/data/{V}/jobs/query/750xx/results"),
]

BLOCKED = [
    ("POST", f"/services/data/{V}/jobs/ingest"),          # the write Bulk endpoint — the near-miss
    ("PATCH", f"/services/data/{V}/sobjects/Account/001"),
    ("DELETE", f"/services/data/{V}/sobjects/Account/001"),
    ("POST", f"/services/data/{V}/sobjects/Account"),
    ("POST", f"/services/data/{V}/composite"),
    ("GET", f"/services/data/{V}/tooling/sobjects/ApexClass"),
    ("POST", f"/services/data/{V}/query"),                # query is a GET; POST-ing it is blocked
    ("DELETE", f"/services/data/{V}/jobs/query/750xx"),   # no DELETE anywhere
]


@pytest.mark.parametrize(("method", "path"), ALLOWED)
def test_allowed(method: str, path: str) -> None:
    assert is_allowed(method, path) is True


@pytest.mark.parametrize(("method", "path"), BLOCKED)
def test_blocked(method: str, path: str) -> None:
    assert is_allowed(method, path) is False


async def test_client_raises_before_send() -> None:
    client = AsyncClient("https://example.my.salesforce.com", "TOKEN")
    try:
        with pytest.raises(WriteAttemptError):
            await client.request("POST", f"/services/data/{V}/jobs/ingest")
    finally:
        await client.aclose()


def test_ingest_and_query_do_not_collide() -> None:
    assert is_allowed("POST", f"/services/data/{V}/jobs/query") is True
    assert is_allowed("POST", f"/services/data/{V}/jobs/ingest") is False
