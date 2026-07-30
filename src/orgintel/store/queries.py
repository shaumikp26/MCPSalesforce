"""Read queries backing the tools. Aggregation happens in DuckDB — the model never sees
rows (DESIGN §1). Each function returns plain Python, shaped into pydantic by server.py.
"""

from __future__ import annotations

from typing import Any

import duckdb

from ..analysis.diff import PrincipalPerms
from ..analysis.snapshot_model import (
    Assignment,
    Principal,
    SnapshotData,
    UserRow,
)


def list_snapshots(conn: duckdb.DuckDBPyConnection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT s.snapshot_id, s.org_id, s.org_alias, s.taken_at, s.status,
               COALESCE(SUM(t.row_count), 0) AS total_rows,
               (SELECT COUNT(*) FROM principals p
                  WHERE p.snapshot_id = s.snapshot_id) AS principals,
               (SELECT COUNT(*) FROM users u
                  WHERE u.snapshot_id = s.snapshot_id) AS users
        FROM snapshots s
        LEFT JOIN snapshot_tables t ON t.snapshot_id = s.snapshot_id
        GROUP BY ALL
        ORDER BY s.taken_at DESC
        """
    ).fetchall()
    cols = ["snapshot_id", "org_id", "org_alias", "taken_at", "status",
            "total_rows", "principal_count", "user_count"]
    return [dict(zip(cols, r, strict=True)) for r in rows]


def snapshot_exists(conn: duckdb.DuckDBPyConnection, snapshot_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM snapshots WHERE snapshot_id = ?", [snapshot_id]
    ).fetchone()
    return row is not None


def partial_tables(conn: duckdb.DuckDBPyConnection, snapshot_id: str) -> list[str]:
    """Tables whose ingest errored — analysis over them must warn (DESIGN §2.1)."""
    rows = conn.execute(
        "SELECT table_name FROM snapshot_tables WHERE snapshot_id = ? AND error IS NOT NULL",
        [snapshot_id],
    ).fetchall()
    return [str(r[0]) for r in rows]


def list_profiles(conn: duckdb.DuckDBPyConnection, snapshot_id: str) -> dict[str, Any]:
    rows = conn.execute(
        """
        WITH prof AS (
            SELECT principal_id, profile_id, api_name, label, license_name
            FROM principals WHERE snapshot_id = ? AND kind = 'profile'
        ),
        uc AS (
            SELECT profile_id,
                   COUNT(*) AS user_count,
                   COUNT(*) FILTER (WHERE is_active) AS active_user_count
            FROM users WHERE snapshot_id = ? GROUP BY profile_id
        ),
        oc AS (
            SELECT parent_id, COUNT(*) AS n FROM object_perms
            WHERE snapshot_id = ? GROUP BY parent_id
        ),
        fc AS (
            SELECT parent_id, COUNT(*) AS n FROM field_perms
            WHERE snapshot_id = ? GROUP BY parent_id
        ),
        sc AS (
            SELECT parent_id, COUNT(*) AS n FROM system_perms
            WHERE snapshot_id = ? GROUP BY parent_id
        ),
        mad AS (
            SELECT parent_id FROM system_perms
            WHERE snapshot_id = ? AND perm_name = 'ModifyAllData'
        )
        SELECT prof.profile_id, COALESCE(prof.label, prof.api_name) AS name,
               prof.license_name,
               COALESCE(uc.user_count, 0), COALESCE(uc.active_user_count, 0),
               COALESCE(oc.n, 0), COALESCE(fc.n, 0), COALESCE(sc.n, 0),
               prof.principal_id IN (SELECT parent_id FROM mad) AS has_mad
        FROM prof
        LEFT JOIN uc ON uc.profile_id = prof.profile_id
        LEFT JOIN oc ON oc.parent_id = prof.principal_id
        LEFT JOIN fc ON fc.parent_id = prof.principal_id
        LEFT JOIN sc ON sc.parent_id = prof.principal_id
        ORDER BY COALESCE(uc.user_count, 0) DESC, name
        """,
        [snapshot_id] * 6,
    ).fetchall()
    cols = ["profile_id", "name", "license_name", "user_count", "active_user_count",
            "object_perm_count", "field_perm_count", "system_perm_count",
            "has_modify_all_data"]
    profiles = [dict(zip(cols, r, strict=True)) for r in rows]
    return {
        "profiles": profiles,
        "total_profiles": len(profiles),
        "unassigned_profiles": sum(1 for p in profiles if p["user_count"] == 0),
    }


def resolve_principal(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, ref: str
) -> dict[str, Any] | None:
    """Resolve a user-supplied ref (profile Id, permset Id, api name, or label) to a
    principal. Profile.Id maps to its shadow permset (the permission-bearing row)."""
    row = conn.execute(
        """
        SELECT principal_id, kind, COALESCE(label, api_name) AS name, label, profile_id
        FROM principals
        WHERE snapshot_id = ?
          AND (principal_id = ? OR profile_id = ? OR api_name = ? OR label = ?)
        ORDER BY (kind = 'profile') DESC
        LIMIT 1
        """,
        [snapshot_id, ref, ref, ref, ref],
    ).fetchone()
    if row is None:
        return None
    return {"principal_id": row[0], "kind": row[1], "name": row[2],
            "label": row[3], "profile_id": row[4]}


def load_principal_perms(
    conn: duckdb.DuckDBPyConnection, snapshot_id: str, principal_id: str
) -> PrincipalPerms:
    obj = conn.execute(
        "SELECT sobject_type, perm_mask FROM object_perms WHERE snapshot_id=? AND parent_id=?",
        [snapshot_id, principal_id],
    ).fetchall()
    fld = conn.execute(
        "SELECT sobject_type, field_name, perm_mask FROM field_perms "
        "WHERE snapshot_id=? AND parent_id=?",
        [snapshot_id, principal_id],
    ).fetchall()
    sysp = conn.execute(
        "SELECT perm_name FROM system_perms WHERE snapshot_id=? AND parent_id=?",
        [snapshot_id, principal_id],
    ).fetchall()
    setup = conn.execute(
        """SELECT setup_entity_id, setup_entity_type, setup_entity_name
           FROM setup_entity_access WHERE snapshot_id=? AND parent_id=?""",
        [snapshot_id, principal_id],
    ).fetchall()
    return PrincipalPerms(
        principal_id=principal_id,
        object_masks={r[0]: int(r[1]) for r in obj},
        field_masks={(r[0], r[1]): int(r[2]) for r in fld},
        system_perms=frozenset(str(r[0]) for r in sysp),
        setup_access={str(r[0]): (str(r[1]), r[2]) for r in setup},
    )


def permissionable_counts(
    conn: duckdb.DuckDBPyConnection, org_id: str
) -> dict[str, int]:
    """From the field catalog: permissionable fields per object, for 'all fields' groups."""
    rows = conn.execute(
        """SELECT sobject_type, COUNT(*) FROM field_catalog
           WHERE org_id = ? AND is_permissionable GROUP BY sobject_type""",
        [org_id],
    ).fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


def load_snapshot_data(conn: duckdb.DuckDBPyConnection, snapshot_id: str) -> SnapshotData:
    """Materialize a whole snapshot into the in-memory model the P2 analysis functions
    consume. This is the one place that turns DuckDB rows into the pure-function input;
    everything downstream is I/O-free. Field perms are the heavy table (~850k rows) — we
    stream them into per-principal dicts in a single pass."""
    org_row = conn.execute(
        "SELECT org_id FROM snapshots WHERE snapshot_id = ?", [snapshot_id]
    ).fetchone()
    org_id = str(org_row[0]) if org_row else ""

    principals: dict[str, Principal] = {}
    profile_shadow: dict[str, str] = {}
    for r in conn.execute(
        """SELECT principal_id, kind, api_name, label, profile_id, license_name, psg_status
           FROM principals WHERE snapshot_id = ?""",
        [snapshot_id],
    ).fetchall():
        p = Principal(
            principal_id=str(r[0]), kind=str(r[1]), api_name=str(r[2]),
            label=r[3], profile_id=r[4], license_name=r[5], psg_status=r[6],
        )
        principals[p.principal_id] = p
        if p.kind == "profile" and p.profile_id:
            profile_shadow[p.profile_id] = p.principal_id

    object_perms: dict[str, dict[str, int]] = {}
    for pid, sobj, mask in conn.execute(
        "SELECT parent_id, sobject_type, perm_mask FROM object_perms WHERE snapshot_id = ?",
        [snapshot_id],
    ).fetchall():
        object_perms.setdefault(str(pid), {})[str(sobj)] = int(mask)

    field_perms: dict[str, dict[tuple[str, str], int]] = {}
    for pid, sobj, fld, mask in conn.execute(
        "SELECT parent_id, sobject_type, field_name, perm_mask FROM field_perms "
        "WHERE snapshot_id = ?",
        [snapshot_id],
    ).fetchall():
        field_perms.setdefault(str(pid), {})[(str(sobj), str(fld))] = int(mask)

    system_perms: dict[str, set[str]] = {}
    for pid, name in conn.execute(
        "SELECT parent_id, perm_name FROM system_perms WHERE snapshot_id = ?",
        [snapshot_id],
    ).fetchall():
        system_perms.setdefault(str(pid), set()).add(str(name))

    users: dict[str, UserRow] = {}
    for r in conn.execute(
        """SELECT user_id, profile_id, is_active, is_service_account, last_login_date
           FROM users WHERE snapshot_id = ?""",
        [snapshot_id],
    ).fetchall():
        users[str(r[0])] = UserRow(
            user_id=str(r[0]), profile_id=str(r[1]), is_active=bool(r[2]),
            is_service_account=bool(r[3]),
            last_login_date=str(r[4]) if r[4] is not None else None,
        )

    assignments_by_user: dict[str, list[Assignment]] = {}
    for assignee, permset, group in conn.execute(
        "SELECT assignee_id, permission_set_id, group_id FROM assignments WHERE snapshot_id = ?",
        [snapshot_id],
    ).fetchall():
        assignments_by_user.setdefault(str(assignee), []).append(
            Assignment(permission_set_id=str(permset), group_id=str(group) if group else None)
        )

    psg_components: dict[str, list[tuple[str, bool]]] = {}
    for group, permset in conn.execute(
        "SELECT group_id, permission_set_id FROM psg_components WHERE snapshot_id = ?",
        [snapshot_id],
    ).fetchall():
        comp = principals.get(str(permset))
        muting = bool(comp and comp.kind == "muting")
        psg_components.setdefault(str(group), []).append((str(permset), muting))

    return SnapshotData(
        snapshot_id=snapshot_id,
        org_id=org_id,
        object_perms=object_perms,
        field_perms=field_perms,
        system_perms={k: frozenset(v) for k, v in system_perms.items()},
        principals=principals,
        profile_shadow=profile_shadow,
        users=users,
        assignments_by_user=assignments_by_user,
        psg_components=psg_components,
        partial_tables=tuple(partial_tables(conn, snapshot_id)),
    )
