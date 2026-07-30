"""Write raw Salesforce records into the DuckDB snapshot. No network here — callers
hand us already-fetched dicts (or, for the big table, CSV paths). See DESIGN §2.6.

Id normalization to 18 chars happens at this boundary so downstream joins never miss.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import duckdb

from ..analysis.permissions import field_mask, object_mask
from ..clients.auth import _to_18


def _id(v: Any) -> str:
    return _to_18(str(v)) if v else ""


def insert_principals(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, rows: list[dict[str, Any]]
) -> None:
    conn.executemany(
        """INSERT INTO principals VALUES
           (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            [
                snapshot_id, _id(r["principal_id"]), r["kind"], r["api_name"],
                r.get("label"), r.get("description"), r.get("namespace_prefix"),
                r.get("is_custom"), _id(r.get("profile_id")) or None,
                _id(r.get("license_id")) or None, r.get("license_name"),
                r.get("user_type"), r.get("psg_status"),
            ]
            for r in rows
        ],
    )


def insert_object_perms(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, records: list[dict[str, Any]]
) -> None:
    rows = []
    for r in records:
        c, rd = bool(r["PermissionsCreate"]), bool(r["PermissionsRead"])
        e, d = bool(r["PermissionsEdit"]), bool(r["PermissionsDelete"])
        va, ma = bool(r["PermissionsViewAllRecords"]), bool(r["PermissionsModifyAllRecords"])
        rows.append([
            snapshot_id, _id(r["ParentId"]), r["SobjectType"],
            c, rd, e, d, va, ma, object_mask(c, rd, e, d, va, ma),
        ])
    conn.executemany("INSERT INTO object_perms VALUES (?,?,?,?,?,?,?,?,?,?)", rows)


def insert_field_perms_csv(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, csv_paths: list[Path]
) -> None:
    """Ingest FieldPermissions Bulk CSV straight into DuckDB — the 850k rows never
    become Python objects. Field ('Account.SSN__c') splits into sobject+field; CSV
    booleans arrive as strings and are cast here (DESIGN §2.6)."""
    for path in csv_paths:
        conn.execute(
            """
            INSERT INTO field_perms
            SELECT
                ? AS snapshot_id,
                "ParentId" AS parent_id,
                "SobjectType" AS sobject_type,
                split_part("Field", '.', 2) AS field_name,
                lower("PermissionsRead") = 'true' AS p_read,
                lower("PermissionsEdit") = 'true' AS p_edit,
                (CASE WHEN lower("PermissionsRead") = 'true' THEN 1 ELSE 0 END)
                  + (CASE WHEN lower("PermissionsEdit") = 'true' THEN 2 ELSE 0 END) AS perm_mask
            FROM read_csv(?, header = true, all_varchar = true)
            """,
            [snapshot_id, str(path)],
        )


def insert_field_perms_records(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, records: list[dict[str, Any]]
) -> None:
    """REST fallback path (sharded by SObject) and the unit-test path."""
    rows = []
    for r in records:
        rd, e = bool(r["PermissionsRead"]), bool(r["PermissionsEdit"])
        field = str(r["Field"])
        fname = field.split(".", 1)[1] if "." in field else field
        rows.append([
            snapshot_id, _id(r["ParentId"]), r["SobjectType"], fname, rd, e, field_mask(rd, e),
        ])
    conn.executemany("INSERT INTO field_perms VALUES (?,?,?,?,?,?,?)", rows)


def insert_system_perms(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, rows: list[dict[str, Any]]
) -> None:
    """rows: {parent_id, perm_name, granted}. Only granted=true is stored."""
    conn.executemany(
        "INSERT INTO system_perms VALUES (?,?,?,?)",
        [[snapshot_id, _id(r["parent_id"]), r["perm_name"], True] for r in rows if r["granted"]],
    )


def insert_setup_entity_access(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, records: list[dict[str, Any]]
) -> None:
    conn.executemany(
        "INSERT INTO setup_entity_access VALUES (?,?,?,?,?)",
        [
            [
                snapshot_id, _id(r["ParentId"]), _id(r["SetupEntityId"]),
                r["SetupEntityType"], r.get("SetupEntityName"),
            ]
            for r in records
        ],
    )


def insert_users(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, rows: list[dict[str, Any]]
) -> None:
    """rows carry is_service_account already derived; NO username/name/email (§2.7)."""
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
        [
            [
                snapshot_id, _id(r["user_id"]), _id(r["profile_id"]), r.get("user_type"),
                bool(r["is_active"]), r.get("last_login_date"), r.get("created_date"),
                bool(r["is_service_account"]),
            ]
            for r in rows
        ],
    )


def insert_assignments(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, records: list[dict[str, Any]]
) -> None:
    conn.executemany(
        "INSERT INTO assignments VALUES (?,?,?,?,?,?)",
        [
            [
                snapshot_id, _id(r["Id"]), _id(r["AssigneeId"]), _id(r["PermissionSetId"]),
                _id(r.get("PermissionSetGroupId")) or None, r.get("ExpirationDate"),
            ]
            for r in records
        ],
    )


def insert_psg_components(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, records: list[dict[str, Any]]
) -> None:
    conn.executemany(
        "INSERT INTO psg_components VALUES (?,?,?)",
        [[snapshot_id, _id(r["PermissionSetGroupId"]), _id(r["PermissionSetId"])] for r in records],
    )


def record_snapshot(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, meta: dict[str, Any]
) -> None:
    conn.execute(
        """INSERT INTO snapshots VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        [
            snapshot_id, _id(meta["org_id"]), meta.get("org_alias"), meta["instance_url"],
            meta.get("is_sandbox"), meta["api_version"], meta["scope"], meta["status"],
            meta["taken_at"], meta.get("completed_at"), meta["tool_version"],
        ],
    )


def record_table_stat(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, stat: dict[str, Any]
) -> None:
    conn.execute(
        "INSERT INTO snapshot_tables VALUES (?,?,?,?,?,?)",
        [
            snapshot_id, stat["table_name"], stat["row_count"], stat["api_calls"],
            stat["elapsed_ms"], stat.get("error"),
        ],
    )
