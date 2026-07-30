"""Pure scoring functions. Given an analysis result + planted ground truth, return a
number. No I/O; unit-tested directly.

The metric targets (from the design):
  sensitive-field recall (detectable) = 1.0   — missing an SSN field is an incident
  cluster purity vs planted roles      > 0.9
  privilege preservation               = 100%  — every user unchanged, exactly
  base-profile count vs optimal        ± 1
"""

from __future__ import annotations

from collections import Counter


def cluster_purity(
    clusters: list[list[str]], singletons: list[str], role_of_profile: dict[str, str]
) -> float:
    """Standard clustering purity: assign each cluster its majority planted-role label,
    count correctly-labelled members, divide by total. Singletons are their own clusters."""
    groups = [list(c) for c in clusters] + [[s] for s in singletons]
    total = sum(len(g) for g in groups)
    if total == 0:
        return 1.0
    correct = 0
    for g in groups:
        labels = Counter(role_of_profile.get(pid, "?") for pid in g)
        correct += labels.most_common(1)[0][1]
    return correct / total


def sensitive_recall(
    found: set[tuple[str, str]], planted: list[tuple[str, str, bool]]
) -> dict[str, float]:
    """Recall over planted sensitive fields, split by whether the name evades the patterns.
    Detectable recall is the hard target (1.0); evasive recall is the model's job (P4)."""
    detect = [(s, f) for s, f, evasive in planted if not evasive]
    evade = [(s, f) for s, f, evasive in planted if evasive]

    def rec(items: list[tuple[str, str]]) -> float:
        if not items:
            return 1.0
        return sum(1 for it in items if it in found) / len(items)

    all_items = [(s, f) for s, f, _ in planted]
    return {
        "detectable": rec(detect),
        "evasive": rec(evade),
        "overall": rec(all_items),
    }


def base_count_error(predicted_base_count: int, optimal: int) -> int:
    return abs(predicted_base_count - optimal)


def privilege_preservation(users_with_changes: int, users_not_covered: int) -> float:
    """Fraction of users whose access is exactly preserved. 1.0 == a valid decomposition."""
    # This is used with a verify result where checked+not_covered == all users.
    # Returns 1.0 only when nothing changed and everyone is covered.
    return 0.0 if (users_with_changes or users_not_covered) else 1.0
