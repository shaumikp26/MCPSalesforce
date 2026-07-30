"""Unit tests for cluster_profiles, find_sensitive_access, verify_decomposition."""

from __future__ import annotations

import pytest

from orgintel.analysis.cluster import cluster_profiles
from orgintel.analysis.sensitive import find_sensitive_access
from orgintel.analysis.snapshot_model import Assignment
from orgintel.analysis.verify import (
    Proposal,
    ProposalError,
    ProposedAssignment,
    ProposedPermissionSet,
    verify_decomposition,
)
from orgintel.config import load_config

from .support import make_snapshot, permset, user


# ---- cluster_profiles ----------------------------------------------------------- #
def test_near_identical_profiles_cluster_and_report_the_difference() -> None:
    snap = make_snapshot(
        [permset("A", kind="profile", profile_id="00eA"),
         permset("B", kind="profile", profile_id="00eB"),
         permset("Z", kind="profile", profile_id="00eZ")],
        object_perms={
            "A": {"Account": 3, "Contact": 3, "Case": 3, "Lead": 3},
            "B": {"Account": 3, "Contact": 3, "Case": 3, "Lead": 1},  # one bit differs
            "Z": {"Widget__c": 63},                                    # unrelated
        },
    )
    res = cluster_profiles(snap, threshold=0.8)
    assert len(res.clusters) == 1
    c = res.clusters[0]
    assert set(c.profile_ids) == {"00eA", "00eB"}
    assert c.differing_count > 0            # the Lead bit difference is surfaced
    assert "00eZ" in res.singletons


def test_cluster_rejects_unknown_metric() -> None:
    snap = make_snapshot([permset("A", kind="profile", profile_id="00eA")])
    with pytest.raises(ValueError, match="metric"):
        cluster_profiles(snap, metric="cosine")


def test_identical_profiles_have_jaccard_one() -> None:
    snap = make_snapshot(
        [permset("A", kind="profile", profile_id="00eA"),
         permset("B", kind="profile", profile_id="00eB")],
        object_perms={"A": {"Account": 7}, "B": {"Account": 7}},
    )
    res = cluster_profiles(snap, threshold=0.99)
    assert res.clusters[0].mean_pairwise_jaccard == 1.0
    assert res.clusters[0].differing_count == 0


# ---- find_sensitive_access ------------------------------------------------------ #
def test_sensitive_field_detected_with_user_count() -> None:
    snap = make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP")],
        field_perms={"prof": {("Account", "SSN__c"): 3, ("Account", "Rev__c"): 1}},
        users={"u1": user("u1", "00eP"), "u2": user("u2", "00eP")},
    )
    res = find_sensitive_access(snap, load_config())
    ssn = [f for f in res.sensitive_fields if f.field == "SSN__c"]
    assert len(ssn) == 1
    assert ssn[0].users_with_read == 2
    assert ssn[0].users_with_edit == 2
    assert "Rev__c" not in {f.field for f in res.sensitive_fields}  # not sensitive


def test_muting_removes_sensitive_access_from_count() -> None:
    snap = make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP"),
         permset("grant"), permset("mute", kind="muting")],
        field_perms={"grant": {("Account", "SSN__c"): 3}, "mute": {("Account", "SSN__c"): 3}},
        users={"u1": user("u1", "00eP")},
        assignments={"u1": [Assignment(permission_set_id="agg", group_id="G1")]},
        psg_components={"G1": [("grant", False), ("mute", True)]},
    )
    res = find_sensitive_access(snap, load_config())
    ssn = next(f for f in res.sensitive_fields if f.field == "SSN__c")
    # The field is still "sensitive" and a principal grants it, but no user effectively has it.
    assert ssn.users_with_read == 0
    assert res.total_users_with_access == 0


def test_partial_field_perms_warns_about_recall() -> None:
    snap = make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP")],
        field_perms={"prof": {("Account", "SSN__c"): 1}},
        users={"u1": user("u1", "00eP")},
        partial=("field_perms",),
    )
    res = find_sensitive_access(snap, load_config())
    assert any("recall" in w.lower() for w in res.warnings)


# ---- verify_decomposition ------------------------------------------------------- #
def _base_snapshot():  # type: ignore[no-untyped-def]
    return make_snapshot(
        [permset("prof", kind="profile", profile_id="00eP"), permset("ps1")],
        object_perms={"prof": {"Account": 3}, "ps1": {"Contact": 3}},
        users={"u1": user("u1", "00eP")},
        assignments={"u1": [Assignment(permission_set_id="ps1", group_id=None)]},
    )


def test_identity_decomposition_verifies() -> None:
    snap = _base_snapshot()
    proposal = Proposal(
        permission_sets=(ProposedPermissionSet(key="base", compose_from=("prof",)),),
        groups=(),
        assignments=(ProposedAssignment(user_id="u1", base_key="base",
                                        permission_set_keys=("ps1",)),),
    )
    res = verify_decomposition(proposal, snap)
    assert res.verified is True
    assert res.users_unchanged == 1


def test_dropped_grant_fails_verification_with_delta() -> None:
    snap = _base_snapshot()
    # Base composes profile but user loses ps1 -> loses Contact CRE.
    proposal = Proposal(
        permission_sets=(ProposedPermissionSet(key="base", compose_from=("prof",)),),
        groups=(),
        assignments=(ProposedAssignment(user_id="u1", base_key="base"),),
    )
    res = verify_decomposition(proposal, snap)
    assert res.verified is False
    assert res.users_with_changes == 1
    assert any("Contact" in tok for tok in res.changes[0].removed)
    assert res.changes[0].added == []


def test_uncovered_user_fails_verification() -> None:
    snap = _base_snapshot()
    proposal = Proposal(
        permission_sets=(ProposedPermissionSet(key="base", compose_from=("prof",)),),
        groups=(),
        assignments=(),  # covers nobody
    )
    res = verify_decomposition(proposal, snap)
    assert res.verified is False
    assert res.users_not_covered == 1


def test_added_grant_also_fails() -> None:
    snap = _base_snapshot()
    # Give the user an extra grant they didn't have -> privilege escalation, must fail.
    proposal = Proposal(
        permission_sets=(
            ProposedPermissionSet(key="base", compose_from=("prof",)),
            ProposedPermissionSet(key="extra", object_grants={"Case": 2}),
        ),
        groups=(),
        assignments=(ProposedAssignment(user_id="u1", base_key="base",
                                        permission_set_keys=("ps1", "extra")),),
    )
    res = verify_decomposition(proposal, snap)
    assert res.verified is False
    assert any("Case" in tok for tok in res.changes[0].added)


def test_compose_cycle_is_rejected() -> None:
    snap = _base_snapshot()
    proposal = Proposal(
        permission_sets=(
            ProposedPermissionSet(key="a", compose_from=("b",)),
            ProposedPermissionSet(key="b", compose_from=("a",)),
        ),
        groups=(),
        assignments=(ProposedAssignment(user_id="u1", base_key="a"),),
    )
    with pytest.raises(ProposalError, match="cycle"):
        verify_decomposition(proposal, snap)
