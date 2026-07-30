"""Deterministic profile clustering (P2, internal). Pure function.

Profiles that grant nearly the same permissions are consolidation candidates. We build a
grant-token set per profile, take pairwise Jaccard, and form clusters as connected
components at a similarity threshold (union-find — deterministic, order-independent).

The valuable output isn't the grouping, it's *the specific permissions that differ
within a cluster*: those are exactly what a permission set should carry so the profiles
can collapse to a shared base. The model names them; this computes them.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

from .snapshot_model import EffectivePermissions, Principal, SnapshotData


@dataclass(frozen=True)
class ProfileCluster:
    profile_ids: list[str]          # public Profile.Id where known, else principal_id
    names: list[str]
    size: int
    mean_pairwise_jaccard: float    # 1.0 == identical
    differing_permissions: list[str]  # tokens in the union but not shared by all members
    differing_count: int


@dataclass(frozen=True)
class ClusterResult:
    clusters: list[ProfileCluster]  # multi-member clusters, largest first
    singletons: list[str]           # profiles that matched nothing above threshold
    threshold: float
    metric: str


def _own_grant_set(p: Principal, snap: SnapshotData) -> frozenset[str]:
    eff = EffectivePermissions(
        object_masks=snap.object_perms.get(p.principal_id, {}),
        field_masks=snap.field_perms.get(p.principal_id, {}),
        system_perms=snap.system_perms.get(p.principal_id, frozenset()),
    )
    return eff.grant_set()


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    union = len(a | b)
    return len(a & b) / union if union else 1.0


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self._parent = {i: i for i in items}

    def find(self, x: str) -> str:
        root = x
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[x] != root:  # path compression
            self._parent[x], x = root, self._parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # Deterministic: smaller id becomes root.
            lo, hi = sorted((ra, rb))
            self._parent[hi] = lo


def cluster_profiles(
    snap: SnapshotData, threshold: float = 0.85, metric: str = "jaccard"
) -> ClusterResult:
    if metric != "jaccard":
        raise ValueError(f"unsupported metric {metric!r}; only 'jaccard' in P2")
    if not 0.0 < threshold <= 1.0:
        raise ValueError(f"threshold must be in (0, 1]; got {threshold}")

    profiles = sorted(snap.profiles(), key=lambda p: p.principal_id)
    gsets = {p.principal_id: _own_grant_set(p, snap) for p in profiles}
    ids = [p.principal_id for p in profiles]

    uf = _UnionFind(ids)
    for a, b in combinations(ids, 2):
        if _jaccard(gsets[a], gsets[b]) >= threshold:
            uf.union(a, b)

    groups: dict[str, list[str]] = {}
    for pid in ids:
        groups.setdefault(uf.find(pid), []).append(pid)

    by_id = {p.principal_id: p for p in profiles}
    clusters: list[ProfileCluster] = []
    singletons: list[str] = []

    for members in groups.values():
        if len(members) == 1:
            singletons.append(_public_id(by_id[members[0]]))
            continue
        member_sets = [gsets[m] for m in members]
        union_tokens: frozenset[str] = frozenset().union(*member_sets)
        shared: frozenset[str] = frozenset.intersection(*member_sets)
        differing = sorted(union_tokens - shared)
        pair_sims = [_jaccard(gsets[a], gsets[b]) for a, b in combinations(members, 2)]
        mean_sim = sum(pair_sims) / len(pair_sims) if pair_sims else 1.0
        clusters.append(
            ProfileCluster(
                profile_ids=[_public_id(by_id[m]) for m in members],
                names=[by_id[m].api_name for m in members],
                size=len(members),
                mean_pairwise_jaccard=round(mean_sim, 4),
                differing_permissions=differing[:50],
                differing_count=len(differing),
            )
        )

    clusters.sort(key=lambda c: c.size, reverse=True)
    return ClusterResult(
        clusters=clusters, singletons=sorted(singletons),
        threshold=threshold, metric=metric,
    )


def _public_id(p: Principal) -> str:
    return p.profile_id or p.principal_id
