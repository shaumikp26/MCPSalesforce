"""P3 harness: generator determinism, planted-name classification, metric correctness,
and an end-to-end scoring smoke test (all fixtures must pass at the deterministic ceiling).
"""

from __future__ import annotations

from evals import metrics
from evals.run import score_fixture
from fixtures.generate import (
    DETECTABLE_SENSITIVE,
    EVASIVE_SENSITIVE,
    build_suite,
    generate_fixture,
)
from orgintel.config import load_config


# ---- generator ------------------------------------------------------------------ #
def test_generation_is_deterministic() -> None:
    a = generate_fixture("x", seed=7)
    b = generate_fixture("x", seed=7)
    assert a.snapshot.object_perms == b.snapshot.object_perms
    assert a.snapshot.field_perms == b.snapshot.field_perms
    assert a.ground_truth.to_dict() == b.ground_truth.to_dict()


def test_different_seeds_differ() -> None:
    a = generate_fixture("x", seed=7)
    b = generate_fixture("x", seed=8)
    assert a.snapshot.field_perms != b.snapshot.field_perms


def test_planted_names_match_their_evasive_flag() -> None:
    """The whole harness rests on these names being classified as claimed."""
    cfg = load_config()
    for name in DETECTABLE_SENSITIVE:
        assert cfg.match_field(name, None, is_encrypted=False), f"{name} should be detectable"
    for name in EVASIVE_SENSITIVE:
        assert not cfg.match_field(name, None, is_encrypted=False), f"{name} should evade"


def test_every_planted_sensitive_field_is_granted() -> None:
    fx = generate_fixture("s", seed=3)
    granted = set()
    for fields in fx.snapshot.field_perms.values():
        granted.update(fields.keys())
    for sf in fx.ground_truth.sensitive_fields:
        assert (sf.sobject, sf.field) in granted


# ---- metrics -------------------------------------------------------------------- #
def test_cluster_purity_perfect_and_mixed() -> None:
    roles = {"a": "R1", "b": "R1", "c": "R2", "d": "R2"}
    assert metrics.cluster_purity([["a", "b"], ["c", "d"]], [], roles) == 1.0
    # one cluster mixes both roles -> majority label covers 3 of 4
    assert metrics.cluster_purity([["a", "b", "c"], ["d"]], [], roles) == 0.75


def test_sensitive_recall_splits_detectable_and_evasive() -> None:
    planted = [("O", "SSN__c", False), ("O", "mbr_num__c", True)]
    found = {("O", "SSN__c")}
    r = metrics.sensitive_recall(found, planted)
    assert r["detectable"] == 1.0
    assert r["evasive"] == 0.0
    assert r["overall"] == 0.5


def test_privilege_preservation_boolean() -> None:
    assert metrics.privilege_preservation(0, 0) == 1.0
    assert metrics.privilege_preservation(1, 0) == 0.0
    assert metrics.privilege_preservation(0, 3) == 0.0


def test_base_count_error() -> None:
    assert metrics.base_count_error(5, 5) == 0
    assert metrics.base_count_error(7, 5) == 2


# ---- end-to-end ----------------------------------------------------------------- #
def test_full_suite_passes_at_deterministic_ceiling() -> None:
    for fx in build_suite():
        r = score_fixture(fx)
        assert r.passed, f"{fx.name} failed: {r.fail_reasons}"
        assert r.detectable_recall == 1.0
        assert r.preservation == 1.0
        assert r.broken_detected is True


def test_evasive_fields_are_missed_by_patterns() -> None:
    # The gap the P4 model must close is real and measured, not hypothetical.
    fx = generate_fixture("s", seed=6)
    r = score_fixture(fx)
    assert r.evasive_recall < 1.0
