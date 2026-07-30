# orgintel eval report — 2026-07-29T02:05:47+00:00

**6/6 fixtures passed.** Scoring the deterministic P2 core; agent metrics (tool calls, tokens, deploy dry-run) deferred to P4/P5.

| fixture | pass | purity | detect-recall | evasive-recall | preservation | base cnt (opt) |
|---|:--:|--:|--:|--:|--:|--:|
| clean_roles | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 6 (6) |
| noisy_roles | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 5 (5) |
| redundant_pair | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 6 (5) |
| critical_diff | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 5 (5) |
| do_not_consolidate | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 8 (8) |
| sensitive_heavy | ✅ | 1.000 (=) | 1.000 (=) | 0.000 | 1 | 5 (5) |

## Notes

- **Evasive-recall** is expected below 1.0: names like `mbr_num__c`/`dob_enc__c` evade the patterns by design. Closing that gap is the P4 model's job; the deterministic ceiling is measured here so a regression in it is visible.
- **Preservation = 1** means verify_decomposition certified a ground-truth-derived decomposition as privilege-preserving for every user; the harness also confirms it catches a deliberately broken one.
