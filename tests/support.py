"""Shared builders for P2 analysis tests. Hand-built SnapshotData — no DB, no network."""

from __future__ import annotations

from orgintel.analysis.snapshot_model import (
    Assignment,
    Principal,
    SnapshotData,
    UserRow,
)


def permset(pid: str, *, kind: str = "permission_set", objs: dict[str, int] | None = None,
            flds: dict[tuple[str, str], int] | None = None,
            sysp: set[str] | None = None, profile_id: str | None = None,
            psg_status: str | None = None) -> Principal:
    return Principal(principal_id=pid, kind=kind, api_name=pid, profile_id=profile_id,
                     psg_status=psg_status)


def make_snapshot(
    principals: list[Principal],
    object_perms: dict[str, dict[str, int]] | None = None,
    field_perms: dict[str, dict[tuple[str, str], int]] | None = None,
    system_perms: dict[str, set[str]] | None = None,
    users: dict[str, UserRow] | None = None,
    assignments: dict[str, list[Assignment]] | None = None,
    psg_components: dict[str, list[tuple[str, bool]]] | None = None,
    partial: tuple[str, ...] = (),
) -> SnapshotData:
    pmap = {p.principal_id: p for p in principals}
    shadow = {p.profile_id: p.principal_id for p in principals
              if p.kind == "profile" and p.profile_id}
    return SnapshotData(
        snapshot_id="TEST",
        org_id="00DTEST",
        object_perms=object_perms or {},
        field_perms=field_perms or {},
        system_perms={k: frozenset(v) for k, v in (system_perms or {}).items()},
        principals=pmap,
        profile_shadow=shadow,
        users=users or {},
        assignments_by_user=assignments or {},
        psg_components=psg_components or {},
        partial_tables=partial,
    )


def user(uid: str, profile_id: str, *, active: bool = True, svc: bool = False) -> UserRow:
    return UserRow(user_id=uid, profile_id=profile_id, is_active=active, is_service_account=svc)
