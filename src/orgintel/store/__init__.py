"""DuckDB snapshot store. Schema + read/write. No network access lives here."""

from . import ingest, queries
from .db import db_path, readonly, writable
from .migrations import MigrationError, migrate

__all__ = ["MigrationError", "db_path", "ingest", "migrate", "queries", "readonly", "writable"]
