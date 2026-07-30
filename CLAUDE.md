# orgintel — conventions for future work

MCP server analyzing Salesforce permission architecture for RBAC remediation. This file
is the contract for extending it. The full design rationale is in
[DESIGN-P1.md](DESIGN-P1.md); this is the short version plus the rules that must not be
broken.

## Two invariants — never violate

1. **Read-only against Salesforce. No DML, ever.** No insert/update/delete/upsert, no
   metadata deploy. Enforced by the `(method, path)` allowlist in
   `clients/transport.py`. Adding a Salesforce call means adding an *allowlisted read
   route* there, deliberately. There is no HTTP `delete/patch/put` anywhere and no
   `DELETE` verb — `tests/test_no_dml_in_source.py` fails the build if that changes.
   The Bulk *query* endpoint is `POST /jobs/query` (a read); the *write* endpoint
   `/jobs/ingest` is one word away and permanently blocked. That near-miss is why the
   guard keys on path, not verb.
2. **No personal identifiers persisted.** No name/username/email column exists on
   `users`; they aren't selected (email) or are derived-then-discarded (username →
   `is_service_account`). `soql_query` redacts identifier columns in results
   (`analysis/redact.py`). Artifacts (P5) inherit this. `user_id` is kept — it's
   pseudonymous. Don't add a PII column "just for debugging."

## Layering — enforced by discipline and imports

```
clients/   async SF wrappers. NO DB, NO business logic. Every request via the guarded AsyncClient.
store/     DuckDB only. NO network. Schema = SQL migration files, not inline strings.
analysis/  pure functions. NO I/O of any kind — network, DB, or model. Unit-tested with plain dicts.
config/    sensitivity.yaml loader.
snapshot.py  the ONE coordinator that spans clients+store (acquisition). Lives above both on purpose.
server.py  FastMCP tools. Thin: validate, delegate, shape output. No logic beyond that.
```

If you're tempted to import `duckdb` into `clients/` or `httpx` into `store/`, stop —
the coordinator (`snapshot.py`) is where they meet.

## The central constraint

The model never sees raw API output. Every tool response:
- is an aggregate / diff / bounded slice, targeted at ~2k tokens;
- carries a `Budget` (`models.py`). A validator **rejects** `truncated=True` without a
  `narrow_with` — a truncation the agent can't act on makes it loop. Always supply the
  concrete next call.

## Salesforce modeling facts baked into the schema

- A **Profile is a PermissionSet** (the shadow permset, `IsOwnedByProfile=true`).
  `ObjectPermissions`/`FieldPermissions.ParentId` always point at a permset. Hence one
  `principals` table discriminated by `kind`. Public identity of a profile is its
  `Profile.Id`, never the shadow permset id (whose Name is machine garbage).
- **Muting** permission sets *subtract* grants. `kind='muting'` exists so P2's
  `effective_permissions` never unions over them. (No org tested has one yet.)
- **PSG `Status`**: an `Outdated` group's aggregate is stale — surface a warning.
- **PSG assignment double-count**: one assignment row carries both `PermissionSetGroupId`
  and `PermissionSetId`; direct-assignment counts must filter `group_id IS NULL`.
- **Absent `field_perms` row = no access**, and SF only makes rows for *permissionable*
  fields. The diff compares (A grants ∪ B grants), not the whole field catalog.
- **`field_perms` has no primary key** (bulk-load speed on 850k rows) and
  **`system_perms` is tall** (immune to SF's thrice-yearly permission additions). Keep
  it that way.

## Migrations

Append-only. Never edit an applied migration file — the runner checksums them and refuses
to start if one changed. New column/table → new `NNNN_name.sql`.

## Dev loop

```bash
uv run pytest         # 51 tests, offline
uv run ruff check src tests
uv run mypy src       # strict
```

Everything in `analysis/` must be unit-testable without a network or a DB. Client tests
use recorded fixtures. One integration test skips unless `ORGINTEL_TEST_ORG` is set.

## P2 analysis core (built)

Pure functions in `analysis/`, no I/O. The in-memory `SnapshotData`
(`analysis/snapshot_model.py`) is built once by `store.queries.load_snapshot_data` and is
the *only* input; every analysis function unit-tests with hand-built fixtures.

- `effective_permissions(user_id, snap)` — union across profile + direct permsets + PSG
  *components*, **minus** muting (bitwise). Computed from components, not the SF-computed
  aggregate, because (a) muting must be explicit/testable and (b) `verify_decomposition`
  evaluates *proposed* structures that have no SF aggregate. Cross-checked on a real org:
  component-resolution == aggregate for all-Updated/no-muting users (40/40 sampled).
- `cluster_profiles(snap, threshold, metric="jaccard")` — connected-components clustering
  (union-find) over profile grant sets; reports the *specific differing permissions*.
- `find_sensitive_access(snap, cfg)` — MCP tool. Recall-first; user counts resolved
  through effective perms so muting doesn't inflate them. Patterns are broad by design.
- `verify_decomposition(proposal, snap)` — MCP tool. Exhaustive/exact: every user's
  effective set BEFORE == AFTER, else the per-user added/removed grants are returned; an
  uncovered user is a failure. Compares `EffectivePermissions` structurally and memoizes
  by (add, mute) source sets — ~6k users collapse to hundreds of `combine()` calls
  (72s → ~5s on the AppFolio org). Only the differing users pay for token flattening.

**Perf gotcha:** never call `.grant_set()` (string tokenization) in a per-user hot loop —
compare `EffectivePermissions` objects directly; flatten only on mismatch.

## Where the model belongs (P4, not yet built)

Deterministic code: clustering, set math, effective-permission computation, diffing,
verification. Model: naming proposed profiles/permsets, rationale, judging whether an
unmatched field name looks sensitive, choosing which analysis to run. The pattern:
**the model orchestrates and narrates; the code computes and verifies.**

## P3 eval harness (built)

Lives at repo root (not under `src/`): `fixtures/generate.py` + `evals/`. Run with
`uv run python -m evals.run` — writes `evals/REPORT.md` and a JSON snapshot to
`evals/history/`, diffing metrics against the previous run so a regression is visible.

- **Fixtures are deterministic given a seed** and ship planted ground truth (which latent
  role each profile came from, which fields are sensitive + whether the name evades the
  patterns, which pairs should collapse, do-not-consolidate cases). A fixture whose answer
  you don't know can't score an analyzer.
- **What's scored:** cluster purity vs planted roles (>0.9), sensitive recall split into
  *detectable* (target 1.0) and *evasive* (expected <1.0 — the P4 gap, measured not
  guessed), and privilege preservation (a ground-truth decomposition must `verify` True;
  the harness also confirms the verifier catches a deliberately broken one).
- **Agent metrics** (tool calls, tokens, deploy dry-run) are deferred to P4/P5 — there's
  no agent to measure yet. The harness scores the deterministic core it's responsible for.

Two gotchas baked into the harness, learned the hard way:
- A planted sensitive field must be *granted by ≥1 principal*, else a recall miss reflects
  absent data, not a detection failure — the generator guarantees coverage.
- A "broken" test decomposition must be *reliably* broken: dropping a deviation permset is
  a no-op when a profile equals its role base. Use a privilege *escalation* instead.

**Tune sensitivity patterns HERE, against ground truth — never by hand.** Recall is the
priority; the harness is what tells you if a pattern change dropped a detectable field.

## P4 agent (built)

`propose_decomposition` (MCP tool, `analysis/propose.py`) computes the structure —
cluster the profiles, derive each cluster's shared **base** and each profile's
**deviation**, carry each user's **existing permset/PSG assignments forward unchanged** —
and **runs it through `verify_decomposition` before returning**. If it doesn't verify,
`proposal` is None and the failure is returned. Names and rationale are NOT produced;
placeholder keys + member names + shared grants are the model's raw material. Validated
on the AppFolio org: 158 profiles → 70 verified bases, all 5,886 users unchanged.

- **Carry-forward is load-bearing.** A profile-only decomposition drops users' separately
  assigned permsets — real-org validation caught it (1,312 users changed) before the fix.
  Muting inside a carried PSG is the one thing the add-only carry-forward can't express;
  verify catches it and the proposal is withheld (no tested org has muting).

The agent lives in `agent/` — an MCP client driving the tools via the Anthropic API
(`claude-opus-5`, adaptive thinking). The model call is behind the `LLM` protocol
(`agent/model.py`), so the loop, bridge, and judge are all tested with a `ScriptedLLM` —
**no API key, no billing**. `ClaudeLLM` is the real path; `orgintel-agent "<task>"` runs
it (the only billable entry point). The model's two jobs: name/justify a verified
decomposition, and judge whether an unmatched field name looks sensitive
(`agent/judge.py`) — the P3 evasive-recall gap. `evals/agent_delta.py` measures the
before/after lift; with the offline stand-in judge it's 0.0 → 1.0, detectable held at 1.0.

## P5 (not yet built)

Artifacts: XLSX sensitive-access workbook, deployable `.permissionset`/`.profile` XML in
an SFDX tree, deploy dry-run, migration plan. P5 inherits the no-PII rule (§2.7): a
workbook says "14 users on this profile", never a roster. P1 `permission_diff` still
rejects PSGs — use `effective_permissions` (P2) when PSG resolution is needed.
