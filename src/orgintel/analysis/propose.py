"""propose_decomposition (P4) — the structure is computed, the naming is the model's job.

The split is the whole point of the project. This function does ONLY the deterministic
part: cluster the profiles, derive a shared *base* permission set per cluster (the grants
every member holds) plus a per-profile *deviation* permission set (what that profile has
beyond the base), assemble the decomposition, and **run it through verify_decomposition**.
It returns placeholder keys (`base_0`, `dev_<profile>`) and the raw material a model needs
to name them — never names or rationale itself.

If the derived decomposition does not verify (every user's effective permissions
unchanged), the failure is returned instead of the proposal. A proposal that can't be
proven privilege-preserving must never reach a customer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .cluster import cluster_profiles
from .permissions import format_obj_mask
from .snapshot_model import SnapshotData
from .verify import (
    Proposal,
    ProposedAssignment,
    ProposedPermissionSet,
    VerifyResult,
    verify_decomposition,
)


@dataclass(frozen=True)
class BaseProposal:
    """One proposed base profile — the shared core of a cluster. The model names it."""

    key: str                          # placeholder, e.g. "base_0"
    member_profile_ids: list[str]     # public Profile.Ids in the cluster
    member_names: list[str]           # current profile names — vocabulary for the model
    user_count: int                   # users who would receive this base
    object_grant_sample: list[str]    # e.g. "Account:CRED" — what the base grants
    shared_grant_count: int
    within_cluster_differences: int   # perms that vary across members (become deviations)


@dataclass(frozen=True)
class DeviationProposal:
    """What one profile keeps beyond its cluster's base — becomes a permission set."""

    key: str
    profile_id: str
    profile_name: str
    grant_count: int
    object_grant_sample: list[str]


@dataclass
class ProposalResult:
    verified: bool
    base_count: int
    target_base_count: int | None
    bases: list[BaseProposal] = field(default_factory=list)
    deviations: list[DeviationProposal] = field(default_factory=list)
    proposal: Proposal | None = None      # the verified structure, for emit/verify reuse
    verify_result: VerifyResult | None = None
    warnings: list[str] = field(default_factory=list)


def _and_masks(masks: list[int]) -> int:
    out = -1
    for m in masks:
        out &= m
    return out if out != -1 else 0


def _object_sample(obj: dict[str, int], cap: int = 8) -> list[str]:
    items = sorted(obj.items(), key=lambda kv: (-kv[1], kv[0]))
    return [f"{sobj}:{format_obj_mask(mask)}" for sobj, mask in items[:cap] if mask]


def propose_decomposition(
    snap: SnapshotData,
    *,
    threshold: float = 0.85,
    target_base_count: int | None = None,
    max_changes: int = 25,
) -> ProposalResult:
    clusters = cluster_profiles(snap, threshold=threshold)
    warnings: list[str] = []
    if snap.partial_tables:
        warnings.append(f"snapshot has partial tables ({', '.join(snap.partial_tables)}); "
                        "the decomposition may be built on incomplete grants")

    # A "group" is a cluster (>=2 profiles) or a singleton. Each becomes one base.
    groups: list[list[str]] = [list(c.profile_ids) for c in clusters.clusters]
    groups += [[s] for s in clusters.singletons]

    # Resolve public profile ids -> shadow principal ids (where grants live).
    def shadow(profile_id: str) -> str | None:
        pid = snap.profile_shadow.get(profile_id)
        if pid is not None:
            return pid
        has_grants = profile_id in snap.object_perms or profile_id in snap.field_perms
        return profile_id if has_grants else None

    base_permsets: list[ProposedPermissionSet] = []
    dev_permsets: list[ProposedPermissionSet] = []
    bases: list[BaseProposal] = []
    deviations: list[DeviationProposal] = []
    profile_base_key: dict[str, str] = {}
    profile_dev_key: dict[str, str] = {}
    name_of = {p.profile_id or p.principal_id: p.api_name for p in snap.profiles()}

    for i, members in enumerate(groups):
        pids = [pid for pid in (shadow(m) for m in members) if pid is not None]
        if not pids:
            continue
        obj_sets = [snap.object_perms.get(p, {}) for p in pids]
        fld_sets = [snap.field_perms.get(p, {}) for p in pids]
        sys_sets = [snap.system_perms.get(p, frozenset()) for p in pids]

        common_obj = set.intersection(*[set(o) for o in obj_sets])
        base_obj = {k: _and_masks([o[k] for o in obj_sets]) for k in common_obj}
        base_obj = {k: v for k, v in base_obj.items() if v}
        common_fld = set.intersection(*[set(f) for f in fld_sets])
        base_fld = {k: _and_masks([f[k] for f in fld_sets]) for k in common_fld}
        base_fld = {k: v for k, v in base_fld.items() if v}
        base_sys = frozenset.intersection(*sys_sets) if sys_sets else frozenset()

        base_key = f"base_{i}"
        base_permsets.append(ProposedPermissionSet(
            key=base_key, object_grants=base_obj, field_grants=base_fld, system_grants=base_sys))

        member_names = [name_of.get(m, m) for m in members]
        diff_count = 0
        for m, pid in zip(members, (shadow(x) for x in members), strict=True):
            if pid is None:
                continue
            profile_base_key[m] = base_key
            p_obj = {k: v & ~base_obj.get(k, 0) for k, v in snap.object_perms.get(pid, {}).items()}
            p_obj = {k: v for k, v in p_obj.items() if v}
            p_fld = {k: v & ~base_fld.get(k, 0) for k, v in snap.field_perms.get(pid, {}).items()}
            p_fld = {k: v for k, v in p_fld.items() if v}
            p_sys = snap.system_perms.get(pid, frozenset()) - base_sys
            grant_count = len(p_obj) + len(p_fld) + len(p_sys)
            diff_count += grant_count
            dev_key = f"dev_{m}"
            profile_dev_key[m] = dev_key
            dev_permsets.append(ProposedPermissionSet(
                key=dev_key, object_grants=p_obj, field_grants=p_fld,
                system_grants=frozenset(p_sys)))
            if grant_count:
                deviations.append(DeviationProposal(
                    key=dev_key, profile_id=m, profile_name=name_of.get(m, m),
                    grant_count=grant_count, object_grant_sample=_object_sample(p_obj)))

        users_here = sum(1 for u in snap.users.values() if u.profile_id in set(members))
        bases.append(BaseProposal(
            key=base_key, member_profile_ids=list(members), member_names=member_names,
            user_count=users_here, object_grant_sample=_object_sample(base_obj),
            shared_grant_count=len(base_obj) + len(base_fld) + len(base_sys),
            within_cluster_differences=diff_count,
        ))

    # Assignment plan: every user gets their cluster's base + their profile's deviation,
    # PLUS their EXISTING permission-set and PSG-component assignments carried forward
    # unchanged. A profile refactor must not touch a user's separately-assigned permsets —
    # dropping them silently is exactly the privilege loss verify_decomposition catches.
    assignments: list[ProposedAssignment] = []
    for uid, u in snap.users.items():
        bkey = profile_base_key.get(u.profile_id)
        # A profile with no captured grants (not in profile_shadow) contributes nothing to
        # effective permissions, so base_key=None + carried assignments still reproduces it.
        keys: list[str] = []
        dkey = profile_dev_key.get(u.profile_id)
        if dkey:
            keys.append(dkey)
        for a in snap.assignments_by_user.get(uid, []):
            if a.group_id is None:
                keys.append(a.permission_set_id)  # existing principal id — _route adds it
                continue
            components = snap.psg_components.get(a.group_id)
            if components:
                # Mirror resolve_user_sources: add non-muting components. (Muting inside a
                # PSG subtracts, which this add-only carry-forward can't express — verify
                # will catch the difference and the proposal is withheld. No tested org
                # has muting, but the guarantee holds regardless.)
                keys.extend(pid for pid, is_muting in components if not is_muting)
            else:
                keys.append(a.permission_set_id)  # fall back to SF's aggregate permset
        assignments.append(ProposedAssignment(
            user_id=uid, base_key=bkey, permission_set_keys=tuple(keys)))

    proposal = Proposal(
        permission_sets=tuple(base_permsets + dev_permsets), groups=(),
        assignments=tuple(assignments),
    )
    vr = verify_decomposition(proposal, snap, max_changes=max_changes)

    return ProposalResult(
        verified=vr.verified,
        base_count=len(bases),
        target_base_count=target_base_count,
        bases=bases,
        deviations=deviations,
        proposal=proposal if vr.verified else None,
        verify_result=vr,
        warnings=warnings + ([] if vr.verified else
                             ["decomposition did NOT verify — returning the failure, not it"]),
    )
