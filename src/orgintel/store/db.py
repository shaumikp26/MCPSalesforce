"""DuckDB connection management.

One database file (DESIGN §2 decision 1): cross-org comparison is a real question and
DuckDB single-writer is fine for one MCP server process. Location defaults to
``~/.orgintel/snapshots.db`` and is overridable via ``ORGINTEL_DB`` so a client
engagement can be sandboxed to its own file.

Read paths open ``read_only=True`` so an eval run can read a snapshot while the server
holds the writable handle.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import duckdb

from .migrations import migrate

_ENV_VAR = "ORGINTEL_DB"
_DEFAULT = Path.home() / ".orgintel" / "snapshots.db"


def db_path() -> Path:
    override = os.environ.get(_ENV_VAR)
    return Path(override).expanduser() if override else _DEFAULT


@contextmanager
def writable() -> Iterator[duckdb.DuckDBPyConnection]:
    """Open the single writable handle, applying migrations first."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = duckdb.connect(str(path))
    try:
        migrate(conn)
        yield conn
    finally:
        conn.close()


@contextmanager
def readonly() -> Iterator[duckdb.DuckDBPyConnection]:
    """Open a read-only handle. Fails if the DB does not exist yet."""
    path = db_path()
    if not path.exists():
        raise FileNotFoundError(
            f"no snapshot database at {path}. Run snapshot_org first "
            f"(or set {_ENV_VAR} to an existing file)."
        )
    conn = duckdb.connect(str(path), read_only=True)
    try:
        yield conn
    finally:
        conn.close()
