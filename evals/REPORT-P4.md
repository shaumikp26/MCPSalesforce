# orgintel P4 eval delta — sensitive-field recall (judge: offline stand-in)

Evasive-recall lift from the field-name judge. Detectable recall is the P3 deterministic baseline (must stay 1.0).

| fixture | detectable | evasive before | evasive after | lift |
|---|--:|--:|--:|--:|
| clean_roles | 1.000 | 0.000 | 1.000 | +1.000 |
| noisy_roles | 1.000 | 0.000 | 1.000 | +1.000 |
| redundant_pair | 1.000 | 0.000 | 1.000 | +1.000 |
| critical_diff | 1.000 | 0.000 | 1.000 | +1.000 |
| do_not_consolidate | 1.000 | 0.000 | 1.000 | +1.000 |
| sensitive_heavy | 1.000 | 0.000 | 1.000 | +1.000 |

**Mean evasive recall: 0.000 → 1.000 (+1.000).** Detectable recall unchanged at the P3 ceiling.

> The judge here is an offline stand-in. The real judge is Claude (`model_field_judge(ClaudeLLM())`); running it needs an Anthropic credential and bills. Trust the *shape* of the lift, not the stand-in's absolute number.
