"""Read-only transport guard. See DESIGN-P1.md §5.

The obvious guard — "GET only" — is WRONG: Bulk API 2.0 query requires
``POST /jobs/query`` to create the (read) job. So the allowlist is on (method, path
pattern), not on HTTP verb. Anything not explicitly allowed raises ``WriteAttemptError``
before the request leaves the process. Deny by default; adding a route is a deliberate,
reviewable edit to the table below.

This is a MECHANISM, not a policy: no bug in a higher layer can produce a write, because
the write never reaches the network. ``AsyncClient`` here wraps httpx and is the only
way the rest of the codebase is permitted to reach Salesforce.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

# Each entry: (method, compiled regex over the URL path). vXX.0 is templated.
# NOTE the near-miss guarded against: /jobs/query (read) is allowed; /jobs/ingest
# (the WRITE Bulk endpoint) is not, and never will be.
_V = r"v\d+\.\d+"
_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(rf"^/services/data/{_V}/query/?$")),
    ("GET", re.compile(rf"^/services/data/{_V}/query/[\w-]+$")),  # queryMore locator
    ("GET", re.compile(rf"^/services/data/{_V}/sobjects/[\w]+/describe/?$")),
    ("GET", re.compile(rf"^/services/data/{_V}/limits/?$")),
    ("POST", re.compile(rf"^/services/data/{_V}/jobs/query/?$")),  # Bulk 2.0 job = a READ
    ("GET", re.compile(rf"^/services/data/{_V}/jobs/query/[\w-]+/?$")),
    ("GET", re.compile(rf"^/services/data/{_V}/jobs/query/[\w-]+/results/?$")),
)


class WriteAttemptError(RuntimeError):
    """A request to a non-allowlisted (method, path) was blocked before being sent.
    orgintel is read-only; this should only ever fire on a coding mistake."""


def is_allowed(method: str, path: str) -> bool:
    method = method.upper()
    return any(m == method and pat.match(path) for m, pat in _ALLOWLIST)


def _check(method: str, url: str) -> None:
    path = httpx.URL(url).path
    if not is_allowed(method, path):
        raise WriteAttemptError(
            f"blocked non-allowlisted request {method} {path}. orgintel is read-only "
            f"(DESIGN §5). If this is a legitimate read endpoint, add it to the "
            f"transport allowlist deliberately."
        )


class AsyncClient:
    """httpx.AsyncClient wrapper that enforces the read-only allowlist on every request.

    The auth token is injected per-request and is NEVER logged. Callers pass paths
    relative to the instance URL.
    """

    def __init__(self, instance_url: str, access_token: str, *, timeout: float = 120.0):
        self._token = access_token
        self._client = httpx.AsyncClient(
            base_url=instance_url.rstrip("/"),
            timeout=timeout,
            headers={"Accept": "application/json"},
        )

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        _check(method, path)
        headers = dict(kwargs.pop("headers", {}))
        headers["Authorization"] = f"Bearer {self._token}"
        return await self._client.request(method, path, headers=headers, **kwargs)

    async def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", path, **kwargs)
