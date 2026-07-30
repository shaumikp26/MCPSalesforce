"""Thin async REST wrapper: SOQL query + pagination, describe, limits. No business
logic, no DB access. Returns raw dicts. All requests go through the read-only
``AsyncClient`` transport guard.
"""

from __future__ import annotations

from typing import Any

from .transport import AsyncClient


class RestClient:
    def __init__(self, client: AsyncClient, api_version: str):
        self._c = client
        self._v = api_version if api_version.startswith("v") else f"v{api_version}"

    @property
    def _base(self) -> str:
        return f"/services/data/{self._v}"

    async def query_all(self, soql: str) -> tuple[list[dict[str, Any]], int, int]:
        """Run SOQL and follow nextRecordsUrl to completion.

        Returns (records, total_size, api_calls). The 2000-row batch is a *page* size,
        not a result cap — the silent failure mode is taking only the first page.
        """
        records: list[dict[str, Any]] = []
        resp = await self._c.get(f"{self._base}/query", params={"q": soql})
        resp.raise_for_status()
        page = resp.json()
        total = int(page.get("totalSize", 0))
        records.extend(page.get("records", []))
        api_calls = 1

        while not page.get("done", True) and page.get("nextRecordsUrl"):
            # nextRecordsUrl is an absolute path under /services/data — allowlisted.
            resp = await self._c.get(page["nextRecordsUrl"])
            resp.raise_for_status()
            page = resp.json()
            records.extend(page.get("records", []))
            api_calls += 1

        return records, total, api_calls

    async def query_page(self, soql: str, *, max_rows: int) -> dict[str, Any]:
        """Single page, for soql_query. Caller enforces max_rows via LIMIT already."""
        resp = await self._c.get(f"{self._base}/query", params={"q": soql})
        resp.raise_for_status()
        page: dict[str, Any] = resp.json()
        page["records"] = page.get("records", [])[:max_rows]
        return page

    async def describe(self, api_name: str) -> dict[str, Any]:
        resp = await self._c.get(f"{self._base}/sobjects/{api_name}/describe")
        resp.raise_for_status()
        result: dict[str, Any] = resp.json()
        return result

    async def limits(self) -> dict[str, Any]:
        resp = await self._c.get(f"{self._base}/limits")
        resp.raise_for_status()
        result: dict[str, Any] = resp.json()
        return result
