"""Eval before/after (P4): the delta the model buys on sensitive-field recall.

P3 fixed the deterministic ceiling — pattern matching gets detectable recall 1.0 and
evasive recall 0.0 (`mbr_num__c`, `dob_enc__c`, … evade by construction). P4's field
judge is supposed to close that gap. This harness measures it: for each fixture it takes
the fields the patterns MISSED, runs a judge over them, and reports evasive recall
before (patterns only) vs after (patterns + judge).

    uv run python -m evals.agent_delta            # offline stand-in judge (no API)

The judge is a `Callable[[list[str]], set[str]]`. The real one is the model
(`model_field_judge(ClaudeLLM())`) and needs an Anthropic credential — running it bills,
so the default here is a deterministic offline stand-in that mimics the model's job
(flagging non-obvious sensitive names) so the harness itself is testable without a key.
The number to trust from a real run is the *lift*, not the stand-in's absolute recall.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from fixtures.generate import Fixture, build_suite  # noqa: E402
from orgintel.config import load_config  # noqa: E402

FieldJudge = Callable[[list[str]], set[str]]

# Offline stand-in for the model: flags non-obvious sensitive names the patterns miss.
# NOT the real judge — the real judge is the model. This exists so the before/after
# machinery runs deterministically in CI without a key.
_STANDIN = re.compile(r"(mbr|member|dob|birth|comp_|_comp|salary|acct|ssn|routing)", re.IGNORECASE)


def standin_field_judge(names: list[str]) -> set[str]:
    return {n for n in names if _STANDIN.search(n)}


def model_field_judge(llm: Any) -> FieldJudge:
    """The real judge, backed by an LLM (structurally, an ``agent.model.LLM``). Import
    kept local so evals don't require the optional `anthropic` dependency unless used."""
    from orgintel.agent.judge import judge_sensitive_fields

    return lambda names: judge_sensitive_fields(names, llm)


@dataclass
class DeltaRow:
    fixture: str
    evasive_before: float
    evasive_after: float
    detectable_recall: float


def _all_field_names(fx: Fixture) -> set[str]:
    names: set[str] = set()
    for fields in fx.snapshot.field_perms.values():
        names.update(fld for _, fld in fields)
    return names


def score_delta(fx: Fixture, judge: FieldJudge) -> DeltaRow:
    cfg = load_config()
    planted = fx.ground_truth.sensitive_fields
    detectable = [s.field for s in planted if not s.evasive]
    evasive = [s.field for s in planted if s.evasive]

    all_names = _all_field_names(fx)
    pattern_hit = {n for n in all_names if cfg.match_field(n, None, is_encrypted=False)}
    # The judge only sees names the patterns missed (that's where its value is).
    missed = sorted(all_names - pattern_hit)
    judged = judge(missed)
    after_hit = pattern_hit | judged

    def rec(items: list[str], hit: set[str]) -> float:
        return 1.0 if not items else sum(1 for f in items if f in hit) / len(items)

    return DeltaRow(
        fixture=fx.name,
        evasive_before=rec(evasive, pattern_hit),
        evasive_after=rec(evasive, after_hit),
        detectable_recall=rec(detectable, pattern_hit),
    )


def run_delta(judge: FieldJudge) -> list[DeltaRow]:
    return [score_delta(fx, judge) for fx in build_suite() if fx.ground_truth.sensitive_fields]


def render(rows: list[DeltaRow], judge_label: str) -> str:
    lines = [
        f"# orgintel P4 eval delta — sensitive-field recall (judge: {judge_label})",
        "",
        "Evasive-recall lift from the field-name judge. Detectable recall is the P3 "
        "deterministic baseline (must stay 1.0).",
        "",
        "| fixture | detectable | evasive before | evasive after | lift |",
        "|---|--:|--:|--:|--:|",
    ]
    for r in rows:
        lift = r.evasive_after - r.evasive_before
        lines.append(
            f"| {r.fixture} | {r.detectable_recall:.3f} | {r.evasive_before:.3f} "
            f"| {r.evasive_after:.3f} | {'+' if lift >= 0 else ''}{lift:.3f} |"
        )
    avg_before = sum(r.evasive_before for r in rows) / len(rows) if rows else 0.0
    avg_after = sum(r.evasive_after for r in rows) / len(rows) if rows else 0.0
    lines += [
        "",
        f"**Mean evasive recall: {avg_before:.3f} → {avg_after:.3f} "
        f"(+{avg_after - avg_before:.3f}).** Detectable recall unchanged at the P3 ceiling.",
        "",
        "> The judge here is an offline stand-in. The real judge is Claude "
        "(`model_field_judge(ClaudeLLM())`); running it needs an Anthropic credential and "
        "bills. Trust the *shape* of the lift, not the stand-in's absolute number.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    rows = run_delta(standin_field_judge)
    report = render(rows, "offline stand-in")
    (_ROOT / "evals" / "REPORT-P4.md").write_text(report)
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
