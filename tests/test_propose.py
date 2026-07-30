"""propose_decomposition: recovers a verified structure, carries forward existing
assignments, and WITHHOLDS the proposal when it can't verify."""

from __future__ import annotations

from orgintel.analysis import propose_decomposition
from orgintel.analysis.permissions import object_mask
from orgintel.analysis.snapshot_model import Assignment

from .support import make_snapshot, permset, user


def _roles_snapshot():  # type: ignore[no-untyped-def]
    r = object_mask(True, True, True, False, False, False)  # CRE
    # Two near-identical profiles (should cluster into one base) + a distinct one.
    return make_snapshot(
        [permset("A", kind="profile", profile_id="00eA"),
         permset("B", kind="profile", profile_id="00eB"),
         permset("Z", kind="profile", profile_id="00eZ")],
        object_perms={
            "A": {"Account": r, "Contact": r, "Case": r},
            "B": {"Account": r, "Contact": r, "Case": r, "Lead": 2},  # one extra grant
            "Z": {"Widget__c": 63},
        },
        users={
            "u1": user("u1", "00eA"), "u2": user("u2", "00eB"), "u3": user("u3", "00eZ"),
        },
    )


def test_clusters_recover_and_verify() -> None:
    snap = _roles_snapshot()
    r = propose_decomposition(snap, threshold=0.8)
    assert r.verified is True
    assert r.verify_result is not None
    assert r.verify_result.users_with_changes == 0
    assert r.verify_result.users_not_covered == 0
    assert r.proposal is not None
    # A and B collapse into one base; Z is its own.
    assert r.base_count == 2


def test_deviation_captured_for_within_cluster_difference() -> None:
    snap = _roles_snapshot()
    r = propose_decomposition(snap, threshold=0.8)
    # B's extra Lead grant must show up as a deviation permset (else verify would fail).
    dev_profiles = {d.profile_id for d in r.deviations}
    assert "00eB" in dev_profiles


def test_existing_assignments_are_carried_forward() -> None:
    # A user with a directly-assigned permission set must keep it — a profile refactor
    # that drops it is exactly the privilege loss verify catches.
    r = object_mask(False, True, False, False, False, False)  # R
    snap = make_snapshot(
        [permset("A", kind="profile", profile_id="00eA"), permset("ps_extra")],
        object_perms={"A": {"Account": r}, "ps_extra": {"Contact": r, "Lead": r}},
        users={"u1": user("u1", "00eA")},
        assignments={"u1": [Assignment(permission_set_id="ps_extra", group_id=None)]},
    )
    res = propose_decomposition(snap, threshold=0.8)
    assert res.verified is True
    assert res.verify_result.users_with_changes == 0


def test_unverifiable_proposal_is_withheld() -> None:
    # A muting component subtracts grants; propose's add-only carry-forward can't express
    # that, so effective(after) gains grants muting removed. verify catches it and the
    # proposal must be WITHHELD rather than returned wrong.
    r = object_mask(False, True, True, False, False, False)  # RE
    snap = make_snapshot(
        [permset("A", kind="profile", profile_id="00eA"),
         permset("grant"), permset("mute", kind="muting")],
        object_perms={"A": {"Account": r}, "grant": {"Case": r}, "mute": {"Case": r}},
        users={"u1": user("u1", "00eA")},
        assignments={"u1": [Assignment(permission_set_id="agg", group_id="G1")]},
        psg_components={"G1": [("grant", False), ("mute", True)]},  # grant Case, then mute it
    )
    res = propose_decomposition(snap, threshold=0.8)
    assert res.verified is False
    assert res.proposal is None                     # withheld, not returned
    assert res.verify_result.users_with_changes >= 1
