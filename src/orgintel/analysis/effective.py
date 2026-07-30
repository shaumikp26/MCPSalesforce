"""Effective-permission resolution — the P2 primitive. Pure function.

Salesforce grants are a UNION: a user has a permission if ANY of their sources grants it
— their profile, their directly-assigned permission sets, and the permission sets inside
any assigned permission set group. **Muting** permission sets are the exception: inside a
PSG they *subtract* grants. So:

    effective = union(profile, direct permsets, non-muting PSG components)
                MINUS union(muting PSG components)

Muting is applied bitwise (it removes specific CRUD/RE bits, not whole objects). This is
computed from PSG *components*, not the SF-computed aggregate permset, for two reasons:
(1) it makes muting explicit and testable, and (2) verify_decomposition must evaluate
*proposed* structures that have no SF aggregate yet. On a real org with all-Updated PSGs
and no muting, this must equal the aggregate — a cross-check we exploit in tests.
"""

from __future__ import annotations

from dataclasses import dataclass

from .snapshot_model import EffectivePermissions, SnapshotData


@dataclass(frozen=True)
class SourceSets:
    """The permsets whose grants a principal accrues (add) or loses (mute)."""

    add: frozenset[str]
    mute: frozenset[str]
    warnings: tuple[str, ...] = ()


def resolve_user_sources(user_id: str, snap: SnapshotData) -> SourceSets:
    """Collect the add/mute permset ids for a user from profile + assignments + PSGs."""
    user = snap.users.get(user_id)
    if user is None:
        raise KeyError(f"user {user_id!r} not in snapshot")

    add: set[str] = set()
    mute: set[str] = set()
    warnings: list[str] = []

    shadow = snap.profile_shadow.get(user.profile_id)
    if shadow is not None:
        add.add(shadow)
    else:
        warnings.append(f"user's profile {user.profile_id} has no shadow permset in snapshot")

    for a in snap.assignments_by_user.get(user_id, []):
        if a.group_id is None:
            add.add(a.permission_set_id)
            continue
        components = snap.psg_components.get(a.group_id)
        status = snap.principals[a.group_id].psg_status if a.group_id in snap.principals else None
        if status == "Outdated":
            warnings.append(f"PSG {a.group_id} is Outdated; its effective grants may be stale")
        if components:
            for permset_id, is_muting in components:
                (mute if is_muting else add).add(permset_id)
        else:
            # No components captured — fall back to the SF aggregate (already muting-applied).
            add.add(a.permission_set_id)

    return SourceSets(add=frozenset(add), mute=frozenset(mute), warnings=tuple(warnings))


def combine_sources(sources: SourceSets, snap: SnapshotData) -> EffectivePermissions:
    """Union the add permsets, subtract the mute permsets, bitwise. Pure set math."""
    obj: dict[str, int] = {}
    fld: dict[tuple[str, str], int] = {}
    sysp: set[str] = set()

    for pid in sources.add:
        for sobj, mask in snap.object_perms.get(pid, {}).items():
            obj[sobj] = obj.get(sobj, 0) | mask
        for key, mask in snap.field_perms.get(pid, {}).items():
            fld[key] = fld.get(key, 0) | mask
        sysp |= snap.system_perms.get(pid, frozenset())

    if sources.mute:
        obj_mute: dict[str, int] = {}
        fld_mute: dict[tuple[str, str], int] = {}
        sys_mute: set[str] = set()
        for pid in sources.mute:
            for sobj, mask in snap.object_perms.get(pid, {}).items():
                obj_mute[sobj] = obj_mute.get(sobj, 0) | mask
            for key, mask in snap.field_perms.get(pid, {}).items():
                fld_mute[key] = fld_mute.get(key, 0) | mask
            sys_mute |= snap.system_perms.get(pid, frozenset())
        for sobj, m in list(obj.items()):
            obj[sobj] = m & ~obj_mute.get(sobj, 0)
        for key, m in list(fld.items()):
            fld[key] = m & ~fld_mute.get(key, 0)
        sysp -= sys_mute

    # Drop zeroed entries: removed-by-muting is indistinguishable from never-granted.
    obj = {k: v for k, v in obj.items() if v}
    fld = {k: v for k, v in fld.items() if v}
    return EffectivePermissions(object_masks=obj, field_masks=fld, system_perms=frozenset(sysp))


def effective_permissions(user_id: str, snap: SnapshotData) -> EffectivePermissions:
    """A user's full effective permission set (union across sources, minus muting)."""
    return combine_sources(resolve_user_sources(user_id, snap), snap)
