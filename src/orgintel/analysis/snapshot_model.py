"""In-memory snapshot representation for the pure P2 analysis functions.

These are plain dataclasses of dicts — no DuckDB, no network. ``store.queries`` builds a
SnapshotData from the database; every function in this package operates only on it, so
they unit-test with hand-built fixtures (DESIGN: analysis/ has no I/O).

Perm maps are keyed by *principal_id* (a permission set — recall a Profile IS a permset).
Masks use the bit layout from ``permissions.py``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str  # profile | permission_set | psg_aggregate | muting | permission_set_group
    api_name: str
    label: str | None = None
    profile_id: str | None = None
    license_name: str | None = None
    psg_status: str | None = None


@dataclass(frozen=True)
class Assignment:
    permission_set_id: str  # aggregate permset id when group_id is set
    group_id: str | None    # non-null => a PSG assignment


@dataclass(frozen=True)
class UserRow:
    user_id: str
    profile_id: str
    is_active: bool
    is_service_account: bool
    last_login_date: str | None = None


@dataclass(frozen=True)
class EffectivePermissions:
    """A resolved, muting-applied permission set. object_masks/field_masks are minimal:
    a zero mask is never stored (removed by muting == absent)."""

    object_masks: dict[str, int]                 # sobject -> mask
    field_masks: dict[tuple[str, str], int]      # (sobject, field) -> mask
    system_perms: frozenset[str]

    def grant_set(self) -> frozenset[str]:
        """Flatten to a hashable set of atomic grant tokens, for Jaccard / set math."""
        tokens: set[str] = set()
        for sobj, mask in self.object_masks.items():
            for bit in (1, 2, 4, 8, 16, 32):
                if mask & bit:
                    tokens.add(f"O:{sobj}:{bit}")
        for (sobj, fld), mask in self.field_masks.items():
            for bit in (1, 2):
                if mask & bit:
                    tokens.add(f"F:{sobj}.{fld}:{bit}")
        tokens.update(f"S:{p}" for p in self.system_perms)
        return frozenset(tokens)


@dataclass(frozen=True)
class SnapshotData:
    snapshot_id: str
    org_id: str
    # principal-level permission maps (parent_id -> ...)
    object_perms: dict[str, dict[str, int]]
    field_perms: dict[str, dict[tuple[str, str], int]]
    system_perms: dict[str, frozenset[str]]
    # topology
    principals: dict[str, Principal]
    profile_shadow: dict[str, str]                 # profile_id -> shadow permset principal_id
    users: dict[str, UserRow]
    assignments_by_user: dict[str, list[Assignment]]
    psg_components: dict[str, list[tuple[str, bool]]]  # group_id -> [(permset_id, is_muting)]
    partial_tables: tuple[str, ...] = ()

    def profiles(self) -> list[Principal]:
        return [p for p in self.principals.values() if p.kind == "profile"]

    def muting_ids(self) -> frozenset[str]:
        return frozenset(pid for pid, p in self.principals.items() if p.kind == "muting")
