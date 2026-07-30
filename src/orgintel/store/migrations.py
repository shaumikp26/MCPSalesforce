"""Migration runner. Applies ``NNNN_name.sql`` files in order, once each, and
refuses to run if an already-applied file has changed on disk (checksum mismatch)."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path

import duckdb

_MIGRATIONS_DIR = Path(__file__).parent / "migrations"
_FILENAME_RE = re.compile(r"^(\d{4})_(.+)\.sql$")


class MigrationError(RuntimeError):
    """A migration file changed after being applied, or numbering is broken."""


def _discover() -> list[tuple[int, str, Path]]:
    found: list[tuple[int, str, Path]] = []
    for path in sorted(_MIGRATIONS_DIR.glob("*.sql")):
        m = _FILENAME_RE.match(path.name)
        if m is None:
            raise MigrationError(f"migration file {path.name!r} must match NNNN_name.sql")
        found.append((int(m.group(1)), m.group(2), path))
    versions = [v for v, _, _ in found]
    if versions != sorted(set(versions)):
        raise MigrationError(f"migration versions not unique/ordered: {versions}")
    return found


def _ensure_ledger(conn: duckdb.DuckDBPyConnection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       VARCHAR NOT NULL,
            checksum   VARCHAR NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL
        )
        """
    )


def _applied(conn: duckdb.DuckDBPyConnection) -> dict[int, str]:
    rows = conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()
    return {int(v): str(c) for v, c in rows}


def migrate(conn: duckdb.DuckDBPyConnection) -> list[int]:
    """Apply any pending migrations. Returns the versions applied this call."""
    _ensure_ledger(conn)
    applied = _applied(conn)
    newly: list[int] = []

    for version, name, path in _discover():
        sql = path.read_text()
        checksum = hashlib.sha256(sql.encode()).hexdigest()
        if version in applied:
            if applied[version] != checksum:
                raise MigrationError(
                    f"migration {version:04d}_{name} changed after being applied "
                    f"(checksum mismatch). Never edit an applied migration; add a new one."
                )
            continue
        # DuckDB DDL is transactional; wrap so a failure leaves no partial schema.
        conn.execute("BEGIN")
        try:
            conn.execute(sql)
            conn.execute(
                "INSERT INTO schema_migrations VALUES (?, ?, ?, ?)",
                [version, name, checksum, datetime.now(UTC)],
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        newly.append(version)

    return newly
