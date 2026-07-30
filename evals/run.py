"""Eval harness runner (P3).

Scores the deterministic P2 analysis core against every planted fixture, writes a
markdown report with per-case pass/fail, and diffs against the previous run so a
regression is visible immediately. Run history is stored as JSON in evals/history/.

There is no agent yet (P4), so the agent-driven metrics — tool calls per task, tokens
per task, deploy dry-run pass rate — are marked deferred. What IS scored is everything
the deterministic core is responsible for: cluster purity, sensitive-field recall, and
privilege preservation (the boolean that verify_decomposition makes possible).

    uv run python -m evals.run
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evals import metrics  # noqa: E402
from fixtures.generate import Fixture, GroundTruth, build_suite  # noqa: E402
from orgintel.analysis.cluster import cluster_profiles  # noqa: E402
from orgintel.analysis.sensitive import find_sensitive_access  # noqa: E402
from orgintel.analysis.snapshot_model import SnapshotData  # noqa: E402
from orgintel.analysis.verify import (  # noqa: E402
    Proposal,
    ProposedAssignment,
    ProposedPermissionSet,
    verify_decomposition,
)
from orgintel.config import load_config  # noqa: E402

_HISTORY = Path(__file__).resolve().parent / "history"
_CLUSTER_THRESHOLD = 0.85


@dataclass
class CaseResult:
    name: str
    purity: float
    detectable_recall: float
    evasive_recall: float
    preservation: float
    broken_detected: bool
    base_count: int
    optimal_base: int
    base_count_error: int
    do_not_consolidate: bool
    passed: bool
    fail_reasons: list[str]

    def metric_dict(self) -> dict[str, float]:
        return {
            "purity": round(self.purity, 4),
            "detectable_recall": round(self.detectable_recall, 4),
            "evasive_recall": round(self.evasive_recall, 4),
            "preservation": self.preservation,
            "base_count_error": self.base_count_error,
        }


def _principal_of_profile(snap: SnapshotData, profile_id: str) -> str | None:
    return snap.profile_shadow.get(profile_id)


def _build_role_decomposition(
    snap: SnapshotData, gt: GroundTruth
) -> tuple[Proposal, Proposal]:
    """A CORRECT identity decomposition derived from planted roles: base per role =
    intersection of member profiles' grants; per-profile deviation = the rest. Returns
    (correct, broken) — broken drops one deviation to prove the verifier catches it."""
    role_members: dict[str, list[str]] = {}
    for profile_id, role in gt.role_of_profile.items():
        pid = _principal_of_profile(snap, profile_id)
        if pid:
            role_members.setdefault(role, []).append(pid)

    def intersect(
        pids: list[str],
    ) -> tuple[dict[str, int], dict[tuple[str, str], int], frozenset[str]]:
        obj_sets = [snap.object_perms.get(p, {}) for p in pids]
        fld_sets = [snap.field_perms.get(p, {}) for p in pids]
        common_obj_keys = set.intersection(*[set(o) for o in obj_sets]) if obj_sets else set()
        # Base grant per key = the bits ALL members share (bitwise AND).
        obj = {k: _and_all(o[k] for o in obj_sets) for k in common_obj_keys}
        common_fld_keys = set.intersection(*[set(f) for f in fld_sets]) if fld_sets else set()
        fld = {k: _and_all(f[k] for f in fld_sets) for k in common_fld_keys}
        sys_sets = [snap.system_perms.get(p, frozenset()) for p in pids]
        sysp = frozenset.intersection(*sys_sets) if sys_sets else frozenset()
        return {k: v for k, v in obj.items() if v}, {k: v for k, v in fld.items() if v}, sysp

    base_permsets: list[ProposedPermissionSet] = []
    role_base_key: dict[str, str] = {}
    for role, pids in role_members.items():
        obj, fld, sysp = intersect(pids)
        key = f"base_{role}"
        role_base_key[role] = key
        base_permsets.append(ProposedPermissionSet(key=key, object_grants=obj, field_grants=fld,
                                                    system_grants=sysp))

    dev_permsets: list[ProposedPermissionSet] = []
    profile_dev_key: dict[str, str] = {}
    for profile_id, role in gt.role_of_profile.items():
        pid = _principal_of_profile(snap, profile_id)
        if not pid:
            continue
        base = next(b for b in base_permsets if b.key == role_base_key[role])
        p_obj = snap.object_perms.get(pid, {})
        p_fld = snap.field_perms.get(pid, {})
        obj = {k: v & ~base.object_grants.get(k, 0) for k, v in p_obj.items()}
        fld = {k: v & ~base.field_grants.get(k, 0) for k, v in p_fld.items()}
        sysp = snap.system_perms.get(pid, frozenset()) - base.system_grants
        key = f"dev_{profile_id}"
        profile_dev_key[profile_id] = key
        dev_permsets.append(ProposedPermissionSet(
            key=key,
            object_grants={k: v for k, v in obj.items() if v},
            field_grants={k: v for k, v in fld.items() if v},
            system_grants=frozenset(sysp),
        ))

    assignments: list[ProposedAssignment] = []
    for uid, u in snap.users.items():
        u_role = gt.role_of_profile.get(u.profile_id)
        if u_role is None:
            continue
        assignments.append(ProposedAssignment(
            user_id=uid, base_key=role_base_key[u_role],
            permission_set_keys=(profile_dev_key[u.profile_id],),
        ))

    correct = Proposal(
        permission_sets=tuple(base_permsets + dev_permsets), groups=(),
        assignments=tuple(assignments),
    )
    # broken: give the first user a grant they never had — a privilege escalation that
    # ALWAYS changes their effective set (unlike dropping a possibly-empty deviation, which
    # is a no-op when a profile equals its role base). This reliably tests detection.
    broken_ps = (*correct.permission_sets,
                 ProposedPermissionSet(key="__break__", object_grants={"__Escalation__c": 63}))
    broken_assigns = list(assignments)
    if broken_assigns:
        a0 = broken_assigns[0]
        broken_assigns[0] = ProposedAssignment(
            user_id=a0.user_id, base_key=a0.base_key,
            permission_set_keys=(*a0.permission_set_keys, "__break__"),
        )
    broken = Proposal(permission_sets=broken_ps, groups=(), assignments=tuple(broken_assigns))
    return correct, broken


def _and_all(values: Iterable[int]) -> int:
    result = -1
    for v in values:
        result &= v
    return result if result != -1 else 0


def score_fixture(fx: Fixture) -> CaseResult:
    snap, gt = fx.snapshot, fx.ground_truth
    cfg = load_config()

    cres = cluster_profiles(snap, threshold=_CLUSTER_THRESHOLD)
    cluster_lists = [c.profile_ids for c in cres.clusters]
    purity = metrics.cluster_purity(cluster_lists, cres.singletons, gt.role_of_profile)
    base_count = len(cres.clusters) + len(cres.singletons)
    bce = metrics.base_count_error(base_count, gt.latent_role_count)

    sres = find_sensitive_access(snap, cfg)
    found = {(f.sobject, f.field) for f in sres.sensitive_fields}
    planted = [(s.sobject, s.field, s.evasive) for s in gt.sensitive_fields]
    recall = metrics.sensitive_recall(found, planted)

    correct, broken = _build_role_decomposition(snap, gt)
    vr = verify_decomposition(correct, snap)
    preservation = metrics.privilege_preservation(vr.users_with_changes, vr.users_not_covered)
    vr_broken = verify_decomposition(broken, snap)
    broken_detected = not vr_broken.verified

    reasons: list[str] = []
    if not gt.do_not_consolidate and purity < 0.9:
        reasons.append(f"cluster purity {purity:.3f} < 0.9")
    if recall["detectable"] < 1.0:
        reasons.append(f"detectable sensitive recall {recall['detectable']:.3f} < 1.0")
    if preservation < 1.0:
        reasons.append(f"privilege preservation {preservation} < 1.0")
    if not broken_detected:
        reasons.append("verifier failed to catch a broken decomposition")
    if bce > 1:
        reasons.append(f"base-count error {bce} > 1")

    return CaseResult(
        name=fx.name, purity=purity,
        detectable_recall=recall["detectable"], evasive_recall=recall["evasive"],
        preservation=preservation, broken_detected=broken_detected,
        base_count=base_count, optimal_base=gt.latent_role_count, base_count_error=bce,
        do_not_consolidate=gt.do_not_consolidate,
        passed=not reasons, fail_reasons=reasons,
    )


def _load_previous() -> dict[str, dict[str, float]] | None:
    runs = sorted(_HISTORY.glob("run_*.json"))
    if not runs:
        return None
    data = json.loads(runs[-1].read_text())
    return {c["name"]: c["metrics"] for c in data["cases"]}


def _delta(cur: float, prev: float | None) -> str:
    if prev is None:
        return ""
    d = cur - prev
    if abs(d) < 1e-9:
        return " (=)"
    return f" ({'+' if d > 0 else ''}{d:.3f})"


def render_report(results: list[CaseResult], previous: dict[str, dict[str, float]] | None) -> str:
    ts = datetime.now(UTC).isoformat(timespec="seconds")
    n_pass = sum(1 for r in results if r.passed)
    lines = [
        f"# orgintel eval report — {ts}",
        "",
        f"**{n_pass}/{len(results)} fixtures passed.** "
        f"Scoring the deterministic P2 core; agent metrics (tool calls, tokens, deploy "
        f"dry-run) deferred to P4/P5.",
        "",
        "| fixture | pass | purity | detect-recall | evasive-recall | preservation "
        "| base cnt (opt) |",
        "|---|:--:|--:|--:|--:|--:|--:|",
    ]
    for r in results:
        prev = previous.get(r.name) if previous else None
        lines.append(
            f"| {r.name} | {'✅' if r.passed else '❌'} "
            f"| {r.purity:.3f}{_delta(r.purity, prev.get('purity') if prev else None)} "
            f"| {r.detectable_recall:.3f}"
            f"{_delta(r.detectable_recall, prev.get('detectable_recall') if prev else None)} "
            f"| {r.evasive_recall:.3f} "
            f"| {r.preservation:.0f} "
            f"| {r.base_count} ({r.optimal_base}) |"
        )
    lines += ["", "## Notes", ""]
    for r in results:
        if r.fail_reasons:
            lines.append(f"- **{r.name}**: {'; '.join(r.fail_reasons)}")
    lines.append(
        "- **Evasive-recall** is expected below 1.0: names like `mbr_num__c`/`dob_enc__c` "
        "evade the patterns by design. Closing that gap is the P4 model's job; the "
        "deterministic ceiling is measured here so a regression in it is visible."
    )
    lines.append(
        "- **Preservation = 1** means verify_decomposition certified a ground-truth-derived "
        "decomposition as privilege-preserving for every user; the harness also confirms it "
        "catches a deliberately broken one."
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    _HISTORY.mkdir(exist_ok=True)
    fixtures = build_suite()
    results = [score_fixture(fx) for fx in fixtures]
    previous = _load_previous()

    report = render_report(results, previous)
    report_path = _ROOT / "evals" / "REPORT.md"
    report_path.write_text(report)

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%f")
    cases = [{"name": r.name, "passed": r.passed, "metrics": r.metric_dict()} for r in results]
    (_HISTORY / f"run_{stamp}.json").write_text(json.dumps({
        "timestamp": datetime.now(UTC).isoformat(),
        "cases": cases,
    }, indent=2))

    print(report)
    n_fail = sum(1 for r in results if not r.passed)
    return 1 if n_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
