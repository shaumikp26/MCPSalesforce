"""Bulk API 2.0 query client (DESIGN §2.6). Required in P1: the AppFolio org has
857k FieldPermissions rows, and REST queryMore is a serial locator chain — ~429
sequential round trips on that one table. Bulk runs the query server-side and streams
CSV back.

Crucially, results are written straight to temp CSV files and the caller gets *paths*.
857k rows never become Python dicts; store/ ingests via DuckDB read_csv. This keeps the
clients layer free of DB knowledge while avoiding a memory blowup.

Job creation is POST /jobs/query — a READ that happens to use POST, which is exactly why
the transport allowlist is (method, path) and not verb-based.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from .transport import AsyncClient


class BulkError(RuntimeError):
    pass


class BulkClient:
    def __init__(self, client: AsyncClient, api_version: str, *, poll_interval: float = 2.0):
        self._c = client
        self._v = api_version if api_version.startswith("v") else f"v{api_version}"
        self._poll = poll_interval

    @property
    def _base(self) -> str:
        return f"/services/data/{self._v}/jobs/query"

    async def query_to_csv(self, soql: str, *, dest_dir: Path) -> tuple[list[Path], int]:
        """Run a Bulk 2.0 query. Returns (csv_chunk_paths, api_calls).

        The job is intentionally NOT deleted afterward — it expires on its own (7 days).
        No DELETE verb appears anywhere in this codebase (DESIGN §5); skipping cleanup
        is the price of that auditable property.
        """
        api_calls = 0

        resp = await self._c.post(
            self._base,
            json={"operation": "query", "query": soql},
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        job_id = resp.json()["id"]
        api_calls += 1

        # Poll to completion.
        while True:
            await asyncio.sleep(self._poll)
            resp = await self._c.get(f"{self._base}/{job_id}")
            resp.raise_for_status()
            state = resp.json()["state"]
            api_calls += 1
            if state == "JobComplete":
                break
            if state in ("Failed", "Aborted"):
                raise BulkError(f"bulk query job {job_id} ended in state {state}")

        # Page results, following the Sforce-Locator header.
        paths: list[Path] = []
        locator: str | None = None
        while True:
            params = {"maxRecords": "50000"}
            if locator:
                params["locator"] = locator
            resp = await self._c.get(
                f"{self._base}/{job_id}/results",
                params=params,
                headers={"Accept": "text/csv"},
            )
            resp.raise_for_status()
            api_calls += 1

            if resp.text and resp.text.strip():
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".csv", dir=dest_dir, delete=False, newline=""
                ) as fd:
                    fd.write(resp.text)
                paths.append(Path(fd.name))

            locator = resp.headers.get("Sforce-Locator")
            if not locator or locator == "null":
                break

        return paths, api_calls
