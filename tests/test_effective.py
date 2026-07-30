"""effective_permissions — the P2 primitive. Property-based tests (hypothesis) for the
union-and-muting semantics, plus concrete cases for profile+PSG resolution."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from orgintel.analysis.effective import SourceSets, combine_sources, effective_permissions
from orgintel.analysis.snapshot_model import Assignment

from .support import make_snapshot, permset, user

# ---- strategies: a snapshot of a few permsets with random grants ---------------- #
_SOBJS = ["Account", "Contact", "Claim__c"]
_FIELDS = [("Account", "SSN__c"), ("Account", "Rev__c"), ("Claim__c", "Amt__c")]
_SYS = ["ModifyAllData", "ViewAllData", "ApiEnabled"]


@st.composite
def _snapshots(draw: st.DrawFn) -> tuple[object, list[str]]:
    n = draw(st.integers(min_value=1, max_value=4))
    ids = [f"p{i}" for i in range(n)]
    objs, flds, sysp = {}, {}, {}
    for pid in ids:
        objs[pid] = {s: draw(st.integers(0, 63)) for s in _SOBJS
                     if draw(st.booleans())}
        flds[pid] = {f: draw(st.integers(1, 3)) for f in _FIELDS if draw(st.booleans())}
        sysp[pid] = {s for s in _SYS if draw(st.booleans())}
    snap = make_snapshot([permset(i) for i in ids], objs, flds, sysp)
    return snap, ids


@given(_snapshots())
def test_order_independence(data: tuple[object, list[str]]) -> None:
    snap, ids = data  # type: ignore[assignment]
    a = combine_sources(SourceSets(frozenset(ids), frozenset()), snap).grant_set()
    b = combine_sources(SourceSets(frozenset(reversed(ids)), frozenset()), snap).grant_set()
    assert a == b


@given(_snapshots())
def test_idempotence(data: tuple[object, list[str]]) -> None:
    snap, ids = data  # type: ignore[assignment]
    once = combine_sources(SourceSets(frozenset(ids[:1]), frozenset()), snap).grant_set()
    twice = combine_sources(SourceSets(frozenset(ids[:1]), frozenset()), snap).grant_set()
    assert once == twice


@given(_snapshots())
def test_union_monotonic_without_muting(data: tuple[object, list[str]]) -> None:
    snap, ids = data  # type: ignore[assignment]
    if len(ids) < 2:
        return
    small = combine_sources(SourceSets(frozenset(ids[:1]), frozenset()), snap).grant_set()
    big = combine_sources(SourceSets(frozenset(ids), frozenset()), snap).grant_set()
    assert small <= big  # adding sources only adds grants


@given(_snapshots())
def test_muting_only_removes(data: tuple[object, list[str]]) -> None:
    snap, ids = data  # type: ignore[assignment]
    if len(ids) < 2:
        return
    unmuted = combine_sources(SourceSets(frozenset(ids), frozenset()), snap).grant_set()
    muted = combine_sources(SourceSets(frozenset(ids), frozenset(ids[-1:])), snap).grant_set()
    assert muted <= unmuted  # muting can only shrink the effective set


@given(_snapshots())
def test_self_mute_annihilates(data: tuple[object, list[str]]) -> None:
    snap, ids = data  # type: ignore[assignment]
    # A source muted by itself contributes nothing.
    eff = combine_sources(SourceSets(frozenset(ids[:1]), frozenset(ids[:1])), snap).grant_set()
    assert eff == frozenset()


# ---- concrete resolution cases -------------------------------------------------- #
def test_profile_plus_direct_permset_unions() -> None:
    snap = make_snapshot(
        [permset("prof_shadow", kind="profile", profile_id="00eP"),
         permset("ps_extra")],
        object_perms={"prof_shadow": {"Account": 2}, "ps_extra": {"Account": 4, "Contact": 2}},
        users={"u1": user("u1", "00eP")},
        assignments={"u1": [Assignment(permission_set_id="ps_extra", group_id=None)]},
    )
    eff = effective_permissions("u1", snap)
    assert eff.object_masks["Account"] == 6  # 2 | 4
    assert eff.object_masks["Contact"] == 2


def test_psg_component_resolution_with_muting() -> None:
    snap = make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP"),
         permset("comp_grant"), permset("comp_mute", kind="muting")],
        object_perms={"prof": {"Account": 2},
                      "comp_grant": {"Account": 4, "Case": 2},
                      "comp_mute": {"Case": 2}},  # mutes Read on Case
        users={"u1": user("u1", "00eP")},
        assignments={"u1": [Assignment(permission_set_id="agg", group_id="G1")]},
        psg_components={"G1": [("comp_grant", False), ("comp_mute", True)]},
    )
    eff = effective_permissions("u1", snap)
    assert eff.object_masks["Account"] == 6      # profile Read | component Edit
    assert "Case" not in eff.object_masks        # granted then muted away


def test_outdated_psg_warns() -> None:
    from orgintel.analysis.effective import resolve_user_sources
    snap = make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP"),
         permset("agg", kind="psg_aggregate", psg_status="Outdated"),
         permset("comp")],
        users={"u1": user("u1", "00eP")},
        assignments={"u1": [Assignment(permission_set_id="agg", group_id="agg")]},
        psg_components={"agg": [("comp", False)]},
    )
    src = resolve_user_sources("u1", snap)
    assert any("Outdated" in w for w in src.warnings)
