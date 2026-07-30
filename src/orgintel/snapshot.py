"""snapshot_org coordinator. Orchestrates auth -> clients (fetch) -> store (ingest).

Lives above the layers on purpose: clients never touch the DB, store never touches the
network, so the code that combines both belongs here rather than in either. server.py
calls run_snapshot() and shapes the returned dict into SnapshotSummary.

Concurrency: independent tables fetch under a bounded semaphore (default 5). Within one
table, REST pagination is serial and FieldPermissions uses Bulk 2.0 (DESIGN §2.6).
Per-table failures are isolated — one table erroring yields a *partial* snapshot that is
loudly marked, not a total failure.
"""

from __future__ import annotations

import asyncio
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .clients.auth import OrgAuth
from .clients.bulk import BulkClient
from .clients.rest import RestClient
from .config import load_config
from .ids import new_ulid
from .store import ingest

# Scope tokens -> whether a table is fetched. principals are always fetched (cheap,
# and every downstream tool needs them).
DEFAULT_SCOPE = ["object_perms", "field_perms", "system_perms",
                 "setup_entity_access", "users", "assignments"]

_TYPE_TO_KIND = {
    "Profile": "profile",
    "Regular": "permission_set",
    "Standard": "permission_set",
    "Session": "permission_set",
    "Group": "psg_aggregate",
    "Muting": "muting",
}


def _nested(rec: dict[str, Any], *path: str) -> Any:
    cur: Any = rec
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


async def _fetch_principals(rest: RestClient) -> list[dict[str, Any]]:
    permsets, _, _ = await rest.query_all(
        "SELECT Id, Name, Label, Description, IsCustom, NamespacePrefix, ProfileId, "
        "Type, LicenseId, License.Name, Profile.Name, Profile.UserLicense.Name "
        "FROM PermissionSet"
    )
    out: list[dict[str, Any]] = []
    for r in permsets:
        kind = _TYPE_TO_KIND.get(str(r.get("Type")), "permission_set")
        is_profile = kind == "profile"
        pname = _nested(r, "Profile", "Name")
        out.append({
            "principal_id": r["Id"],
            "kind": kind,
            "api_name": (pname if is_profile else r.get("Name")) or r["Id"],
            "label": (pname if is_profile else r.get("Label")),
            "description": r.get("Description"),
            "namespace_prefix": r.get("NamespacePrefix"),
            "is_custom": r.get("IsCustom"),
            "profile_id": r.get("ProfileId") if is_profile else None,
            "license_id": r.get("LicenseId"),
            "license_name": _nested(r, "Profile", "UserLicense", "Name")
            if is_profile else _nested(r, "License", "Name"),
            "user_type": None,
            "psg_status": None,
        })
    groups, _, _ = await rest.query_all(
        "SELECT Id, DeveloperName, MasterLabel, Description, Status, NamespacePrefix "
        "FROM PermissionSetGroup"
    )
    for g in groups:
        out.append({
            "principal_id": g["Id"], "kind": "permission_set_group",
            "api_name": g.get("DeveloperName") or g["Id"], "label": g.get("MasterLabel"),
            "description": g.get("Description"), "namespace_prefix": g.get("NamespacePrefix"),
            "is_custom": None, "profile_id": None, "license_id": None, "license_name": None,
            "user_type": None, "psg_status": g.get("Status"),
        })
    return out


async def _fetch_system_perms(rest: RestClient) -> list[dict[str, Any]]:
    """Describe PermissionSet, take every boolean Permissions* field, query in chunks,
    and unpivot to (parent_id, perm_name, granted) — tall, so a new SF release needs no
    migration (DESIGN §2.3)."""
    desc = await rest.describe("PermissionSet")
    perm_fields = [
        f["name"] for f in desc.get("fields", [])
        if str(f.get("name", "")).startswith("Permissions") and f.get("type") == "boolean"
    ]
    rows: list[dict[str, Any]] = []
    for i in range(0, len(perm_fields), 100):  # SOQL select-list is generous but not infinite
        chunk = perm_fields[i:i + 100]
        recs, _, _ = await rest.query_all(f"SELECT Id, {', '.join(chunk)} FROM PermissionSet")
        for rec in recs:
            for field in chunk:
                if rec.get(field):
                    rows.append({
                        "parent_id": rec["Id"],
                        "perm_name": field[len("Permissions"):],
                        "granted": True,
                    })
    return rows


async def _fetch_users(rest: RestClient) -> list[dict[str, Any]]:
    cfg = load_config()
    recs, _, _ = await rest.query_all(
        "SELECT Id, ProfileId, UserType, IsActive, LastLoginDate, CreatedDate, Username FROM User"
    )
    # Derive is_service_account, then DISCARD Username — never stored (DESIGN §2.7).
    return [
        {
            "user_id": r["Id"], "profile_id": r.get("ProfileId"), "user_type": r.get("UserType"),
            "is_active": r.get("IsActive"), "last_login_date": r.get("LastLoginDate"),
            "created_date": r.get("CreatedDate"),
            "is_service_account": cfg.is_service_account(str(r.get("Username", ""))),
        }
        for r in recs
    ]


async def run_snapshot(
    auth: OrgAuth,
    conn: Any,
    *,
    org_alias: str | None,
    scope: list[str] | None = None,
    concurrency: int = 5,
) -> dict[str, Any]:
    scope = scope if scope is not None else list(DEFAULT_SCOPE)
    cfg = load_config()
    snapshot_id = new_ulid()
    started = time.monotonic()
    taken_at = datetime.now(UTC)
    sem = asyncio.Semaphore(concurrency)

    from .clients.transport import AsyncClient  # local import keeps module import cheap

    stats: list[dict[str, Any]] = []

    async with AsyncClient(auth.instance_url, auth.access_token) as client:
        rest = RestClient(client, auth.api_version)
        bulk = BulkClient(client, auth.api_version)

        async def timed(name: str, coro: Any) -> tuple[str, Any, dict[str, Any]]:
            t0 = time.monotonic()
            async with sem:
                try:
                    data = await coro
                    err = None
                except Exception as exc:
                    data, err = None, f"{type(exc).__name__}: {exc}"[:300]
            return name, data, {"elapsed_ms": int((time.monotonic() - t0) * 1000), "error": err}

        tasks = [timed("principals", _fetch_principals(rest))]
        if "object_perms" in scope:
            tasks.append(timed("object_perms", rest.query_all(
                "SELECT ParentId, SobjectType, PermissionsCreate, PermissionsRead, "
                "PermissionsEdit, PermissionsDelete, PermissionsViewAllRecords, "
                "PermissionsModifyAllRecords FROM ObjectPermissions")))
        if "system_perms" in scope:
            tasks.append(timed("system_perms", _fetch_system_perms(rest)))
        if "setup_entity_access" in scope:
            types = list(cfg.setup_entity_default_types)
            if "setup_entity_access:apex" in scope:
                types += ["ApexClass", "ApexPage"]
            in_clause = ", ".join(f"'{t}'" for t in types)
            tasks.append(timed("setup_entity_access", rest.query_all(
                f"SELECT ParentId, SetupEntityId, SetupEntityType FROM SetupEntityAccess "
                f"WHERE SetupEntityType IN ({in_clause})")))
        if "users" in scope:
            tasks.append(timed("users", _fetch_users(rest)))
        if "assignments" in scope:
            tasks.append(timed("assignments", rest.query_all(
                "SELECT Id, AssigneeId, PermissionSetId, PermissionSetGroupId, "
                "ExpirationDate FROM PermissionSetAssignment")))
        tasks.append(timed("psg_components", rest.query_all(
            "SELECT PermissionSetGroupId, PermissionSetId FROM PermissionSetGroupComponent")))

        # field_perms via Bulk 2.0, into a temp dir of CSVs (paths, not objects).
        tmpdir = Path(tempfile.mkdtemp(prefix="orgintel_fp_"))
        fp_task = None
        if "field_perms" in scope:
            fp_task = timed("field_perms", bulk.query_to_csv(
                "SELECT ParentId, SobjectType, Field, PermissionsRead, PermissionsEdit "
                "FROM FieldPermissions", dest_dir=tmpdir))

        results = await asyncio.gather(*tasks)
        fp_result = await fp_task if fp_task is not None else None

    # --- ingest (serial; single writer) ---
    by_name = {name: (data, meta) for name, data, meta in results}
    any_error = False

    def stat(name: str, rows: int, api_calls: int, meta: dict[str, Any]) -> None:
        nonlocal any_error
        if meta["error"]:
            any_error = True
        stats.append({"table_name": name, "row_count": rows, "api_calls": api_calls,
                      "elapsed_ms": meta["elapsed_ms"], "error": meta["error"]})

    def rows_of(data: Any) -> tuple[list[dict[str, Any]], int]:
        if data is None:
            return [], 0
        if isinstance(data, tuple):  # query_all -> (records, total, api_calls)
            return data[0], data[2]
        return data, 1

    principals, pcalls = rows_of(by_name["principals"][0])
    ingest.insert_principals(conn, snapshot_id, principals)
    stat("principals", len(principals), pcalls, by_name["principals"][1])

    if "object_perms" in scope:
        recs, calls = rows_of(by_name["object_perms"][0])
        ingest.insert_object_perms(conn, snapshot_id, recs)
        stat("object_perms", len(recs), calls, by_name["object_perms"][1])
    if "system_perms" in scope:
        recs, calls = rows_of(by_name["system_perms"][0])
        ingest.insert_system_perms(conn, snapshot_id, recs)
        stat("system_perms", len(recs), calls, by_name["system_perms"][1])
    if "setup_entity_access" in scope:
        recs, calls = rows_of(by_name["setup_entity_access"][0])
        ingest.insert_setup_entity_access(conn, snapshot_id, recs)
        stat("setup_entity_access", len(recs), calls, by_name["setup_entity_access"][1])
    if "users" in scope:
        recs, calls = rows_of(by_name["users"][0])
        ingest.insert_users(conn, snapshot_id, recs)
        stat("users", len(recs), calls, by_name["users"][1])
    if "assignments" in scope:
        recs, calls = rows_of(by_name["assignments"][0])
        ingest.insert_assignments(conn, snapshot_id, recs)
        stat("assignments", len(recs), calls, by_name["assignments"][1])

    recs, calls = rows_of(by_name["psg_components"][0])
    ingest.insert_psg_components(conn, snapshot_id, recs)
    stat("psg_components", len(recs), calls, by_name["psg_components"][1])

    if fp_result is not None:
        _, fp_data, fp_meta = fp_result
        if fp_data is not None:
            csv_paths, fp_calls = fp_data
            ingest.insert_field_perms_csv(conn, snapshot_id, csv_paths)
            n = conn.execute(
                "SELECT COUNT(*) FROM field_perms WHERE snapshot_id = ?", [snapshot_id]
            ).fetchone()[0]
            stat("field_perms", int(n), fp_calls, fp_meta)
        else:
            stat("field_perms", 0, 0, fp_meta)

    status = "partial" if any_error else "complete"
    completed = datetime.now(UTC)
    ingest.record_snapshot(conn, snapshot_id, {
        "org_id": auth.org_id, "org_alias": org_alias, "instance_url": auth.instance_url,
        "is_sandbox": auth.is_sandbox, "api_version": auth.api_version, "scope": scope,
        "status": status, "taken_at": taken_at, "completed_at": completed,
        "tool_version": __version__,
    })
    for s in stats:
        ingest.record_table_stat(conn, snapshot_id, s)

    return {
        "snapshot_id": snapshot_id, "org_id": auth.org_id, "org_alias": org_alias,
        "instance_url": auth.instance_url, "is_sandbox": auth.is_sandbox,
        "api_version": auth.api_version, "status": status, "taken_at": taken_at,
        "elapsed_ms": int((time.monotonic() - started) * 1000), "tables": stats,
    }
