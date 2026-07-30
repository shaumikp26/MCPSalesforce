"""verify_decomposition (P2, exposed as an MCP tool) — the crown jewel. Pure function.

A permission refactor is *formally checkable*: every user's effective permission set must
be unchanged (or changed only in explicitly approved ways). This turns "did the LLM do a
good job" into a boolean. This function is the boolean.

A proposal defines new permission sets / groups / thin base profiles (grants given
explicitly or composed from existing principals) plus a per-user assignment plan. For
every user we compute effective-AFTER from the proposal and compare it to effective-BEFORE
from the live snapshot, token for token. Any user who gains or loses a grant, or any user
the proposal fails to cover, fails verification.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .effective import SourceSets, combine_sources, resolve_user_sources
from .snapshot_model import EffectivePermissions, SnapshotData


@dataclass(frozen=True)
class ProposedPermissionSet:
    key: str                                   # temp id, e.g. "base_sales"
    object_grants: dict[str, int] = field(default_factory=dict)
    field_grants: dict[tuple[str, str], int] = field(default_factory=dict)
    system_grants: frozenset[str] = frozenset()
    compose_from: tuple[str, ...] = ()         # existing principal_ids or other proposal keys
    is_muting: bool = False


@dataclass(frozen=True)
class ProposedGroup:
    key: str
    component_keys: tuple[str, ...]            # proposal permset keys (some may be muting)


@dataclass(frozen=True)
class ProposedAssignment:
    user_id: str
    base_key: str | None
    permission_set_keys: tuple[str, ...] = ()
    group_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class Proposal:
    permission_sets: tuple[ProposedPermissionSet, ...]
    groups: tuple[ProposedGroup, ...]
    assignments: tuple[ProposedAssignment, ...]


@dataclass(frozen=True)
class UserDelta:
    user_id: str
    added: list[str]     # tokens gained vs before (must be empty to pass)
    removed: list[str]   # tokens lost vs before (must be empty to pass)


@dataclass(frozen=True)
class VerifyResult:
    verified: bool
    users_checked: int
    users_unchanged: int
    users_with_changes: int
    users_not_covered: int
    changes: list[UserDelta]     # bounded sample, worst first
    not_covered_sample: list[str]
    warnings: list[str]


class ProposalError(ValueError):
    """The proposal is structurally invalid (unknown key, cycle in compose_from)."""


def _resolve_permsets(
    proposal: Proposal, snap: SnapshotData
) -> dict[str, EffectivePermissions]:
    """Resolve each proposal permset key to concrete grant maps, following compose_from
    (existing principal ids use snapshot grants; proposal keys recurse). Detects cycles."""
    by_key = {ps.key: ps for ps in proposal.permission_sets}
    resolved: dict[str, EffectivePermissions] = {}
    resolving: set[str] = set()

    def resolve(key: str) -> EffectivePermissions:
        if key in resolved:
            return resolved[key]
        # An existing principal id resolves straight from the snapshot.
        if key not in by_key:
            if key in snap.principals or key in snap.object_perms or key in snap.field_perms:
                return EffectivePermissions(
                    object_masks=dict(snap.object_perms.get(key, {})),
                    field_masks=dict(snap.field_perms.get(key, {})),
                    system_perms=snap.system_perms.get(key, frozenset()),
                )
            raise ProposalError(f"compose_from references unknown key/principal {key!r}")
        if key in resolving:
            raise ProposalError(f"cycle in compose_from at {key!r}")
        resolving.add(key)

        ps = by_key[key]
        obj = dict(ps.object_grants)
        fld = dict(ps.field_grants)
        sysp = set(ps.system_grants)
        for src in ps.compose_from:
            sub = resolve(src)
            for s, m in sub.object_masks.items():
                obj[s] = obj.get(s, 0) | m
            for fk, m in sub.field_masks.items():
                fld[fk] = fld.get(fk, 0) | m
            sysp |= sub.system_perms

        resolving.discard(key)
        eff = EffectivePermissions(object_masks=obj, field_masks=fld, system_perms=frozenset(sysp))
        resolved[key] = eff
        return eff

    for ps in proposal.permission_sets:
        resolve(ps.key)
    return resolved


def verify_decomposition(
    proposal: Proposal, snap: SnapshotData, *, max_changes: int = 25
) -> VerifyResult:
    resolved = _resolve_permsets(proposal, snap)
    by_key = {ps.key: ps for ps in proposal.permission_sets}
    groups = {g.key: g for g in proposal.groups}
    warnings: list[str] = []
    if "field_perms" in snap.partial_tables:
        warnings.append("field_perms is PARTIAL — verification is not exhaustive at field level")

    # Build an augmented snapshot so combine_sources can union proposal permsets by key.
    aug_object = {**snap.object_perms, **{k: v.object_masks for k, v in resolved.items()}}
    aug_field = {**snap.field_perms, **{k: v.field_masks for k, v in resolved.items()}}
    aug_system = {**snap.system_perms, **{k: v.system_perms for k, v in resolved.items()}}
    from dataclasses import replace

    aug = replace(snap, object_perms=aug_object, field_perms=aug_field, system_perms=aug_system)

    def after_sources(a: ProposedAssignment) -> SourceSets:
        add: set[str] = set()
        mute: set[str] = set()
        if a.base_key is not None:
            _route(a.base_key, by_key, add, mute)
        for k in a.permission_set_keys:
            _route(k, by_key, add, mute)
        for gk in a.group_keys:
            g = groups.get(gk)
            if g is None:
                raise ProposalError(f"assignment references unknown group {gk!r}")
            for ck in g.component_keys:
                _route(ck, by_key, add, mute)
        return SourceSets(add=frozenset(add), mute=frozenset(mute))

    covered = {a.user_id for a in proposal.assignments}
    not_covered = [u for u in snap.users if u not in covered]

    # Memoize by (add, mute) source sets — thousands of users share identical sources
    # (same profile, no extra assignments), so this collapses ~6k users to ~hundreds of
    # combine() calls. Compare EffectivePermissions structurally (dict equality); only
    # flatten to grant tokens for the rare users who actually differ.
    before_cache: dict[tuple[frozenset[str], frozenset[str]], EffectivePermissions] = {}
    after_cache: dict[tuple[frozenset[str], frozenset[str]], EffectivePermissions] = {}

    def eff(src: SourceSets, snapshot: SnapshotData, cache: dict) -> EffectivePermissions:  # type: ignore[type-arg]
        key = (src.add, src.mute)
        hit = cache.get(key)
        if hit is None:
            hit = combine_sources(src, snapshot)
            cache[key] = hit
        return hit

    changes: list[UserDelta] = []
    unchanged = 0
    for a in proposal.assignments:
        if a.user_id not in snap.users:
            warnings.append(f"proposal assigns unknown user {a.user_id!r}")
            continue
        before = eff(resolve_user_sources(a.user_id, snap), snap, before_cache)
        after = eff(after_sources(a), aug, after_cache)
        if before == after:
            unchanged += 1
        else:
            bset, aset = before.grant_set(), after.grant_set()
            changes.append(UserDelta(
                user_id=a.user_id,
                added=sorted(aset - bset),
                removed=sorted(bset - aset),
            ))

    checked = unchanged + len(changes)
    # Worst (largest delta) first, bounded.
    changes.sort(key=lambda d: len(d.added) + len(d.removed), reverse=True)
    verified = not changes and not not_covered
    return VerifyResult(
        verified=verified,
        users_checked=checked,
        users_unchanged=unchanged,
        users_with_changes=len(changes),
        users_not_covered=len(not_covered),
        changes=changes[:max_changes],
        not_covered_sample=sorted(not_covered)[:25],
        warnings=warnings,
    )


def _route(
    key: str, by_key: dict[str, ProposedPermissionSet], add: set[str], mute: set[str]
) -> None:
    """A proposal permset flagged is_muting subtracts; everything else adds. Existing
    principal ids (not in by_key) always add."""
    ps = by_key.get(key)
    (mute if (ps is not None and ps.is_muting) else add).add(key)
