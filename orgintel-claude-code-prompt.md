# Claude Code — Bootstrap Prompt for `orgintel`

Paste the block below into Claude Code in an empty directory. It scopes to **P0 + P1 only** on purpose — bootstrap prompts that try to build everything produce plausible-looking scaffolding that doesn't run. Get a working server against a real org first, then use the follow-up prompts at the bottom.

---

## Primary prompt (P0 + P1)

```
I'm building an MCP server called `orgintel` that analyzes Salesforce permission
architecture — profiles, permission sets, and permission set groups — to support
RBAC remediation work. I'm a Salesforce solutions architect; I know the domain
deeply. I'm using this project to build Python and LLM-tooling depth, so favor
idiomatic, well-typed Python and explain non-obvious choices as you go.

Build phase 1 only. Do not scaffold future phases.

## Stack
- Python 3.12, `uv` for dependency management
- `mcp` (official Python SDK) using FastMCP
- `httpx` async for all Salesforce API calls
- `pydantic` v2 for every request/response model
- `duckdb` for the local snapshot store
- `pytest` + `pytest-asyncio`
- `ruff` + `mypy --strict`

## Architecture — follow this layering strictly
- `src/orgintel/clients/` — thin async wrappers over Salesforce REST, Tooling,
  and Metadata APIs. No business logic. No DB access.
- `src/orgintel/store/` — DuckDB snapshot layer. Schema + read/write. No network.
- `src/orgintel/analysis/` — pure functions only. No I/O of any kind. Everything
  here must be unit-testable with plain dicts and dataclasses.
- `src/orgintel/server.py` — FastMCP tool definitions. Thin: validate, delegate
  to analysis, shape output. No logic beyond that.

## THE CENTRAL CONSTRAINT
The LLM must never see raw Salesforce API output. A real org has ~50k
FieldPermissions rows. Every tool returns an aggregate, a diff, or a bounded
slice — never a dump. Enforce this with a shared `token_budget` guard that
truncates oversized responses and explicitly tells the caller it truncated and
how to narrow the query. Design every tool response to fit in roughly 2k tokens.

## Auth (phase 1: option A only)
A. Read the access token and instance URL from an already-authenticated SFDX org
   via `sf org display --json --target-org <alias>`. Parse the JSON, handle the
   CLI being missing or the org not being authenticated with clear errors.
Leave a clean seam for JWT bearer flow later, but do not implement it now.

## Safety — build this in from the start, not later
- The server is read-only unless launched with `--allow-write`. Phase 1 has no
  write tools at all, but the flag and the guard decorator should exist.
- `soql_query` must parse the query and reject anything that isn't a single
  SELECT. Reject DML keywords, multiple statements, and subquery-free `*`.
  Hard-cap rows and truncate wide text columns.

## Phase 1 tools
1. `snapshot_org(org_alias, scope) -> SnapshotSummary`
   Bulk-fetch Profile, PermissionSet, PermissionSetGroup, PermissionSetAssignment,
   ObjectPermissions, FieldPermissions, SetupEntityAccess, and User into DuckDB.
   Return ONLY summary statistics: row counts per table, elapsed time, snapshot_id,
   org_id. Fetch concurrently with a bounded semaphore; handle Salesforce API
   pagination and the 2000-row query cap correctly.
2. `list_snapshots() -> list[SnapshotInfo]`
3. `list_profiles(snapshot_id, include_user_counts=True) -> ProfileSummaryTable`
   Name, license, assigned user count, count of object perms, count of field
   perms. Sorted by user count descending.
4. `describe_object(org_alias, api_name) -> ObjectDescription`
   Fields with API name, label, type, plus a `sensitivity_guess` boolean from a
   configurable pattern list (SSN, DOB, account number, routing, salary, DL, etc).
   Keep the patterns in a YAML config, not hardcoded in Python.
5. `permission_diff(snapshot_id, principal_a, principal_b) -> PermissionDiff`
   Symmetric difference of effective permissions between any two principals
   (profile or permission set). Group results by object; do not list every field
   individually when a whole object differs uniformly — summarize as
   "all 47 fields on Claim__c" instead.
6. `soql_query(org_alias, query, max_rows=200) -> QueryResult`

## DuckDB schema
Design it so multiple snapshots of the same org coexist and can be diffed over
time. Snapshot_id is part of every primary key. Write the schema as SQL migration
files, not inline strings.

## Testing
- Unit tests for everything in `analysis/` using fixture dicts — no mocking of
  network, because there is no network in that layer.
- Client tests against recorded HTTP fixtures.
- One integration test that is skipped unless `ORGINTEL_TEST_ORG` is set.

## Deliverables
- Working code, `uv run` ready
- `README.md`: setup, SFDX auth, how to register with Claude Desktop
  (include the actual claude_desktop_config.json snippet)
- `CLAUDE.md`: architecture, layering rules, the raw-output constraint, and
  conventions for future phases
- `.mcp.json` for local testing

## How to work
Start by proposing the DuckDB schema and the pydantic models for the six tool
responses, and stop for my review before implementing. I care more about the
data model being right than about speed.
```

---

## Follow-up prompts

**P2 — Analysis core**
```
Phase 2: the analysis core. All pure functions in `analysis/`, no I/O, no model calls.

1. `effective_permissions(user_id, snapshot)` — resolve a user's full effective
   permission set across profile + assigned permission sets + PSGs, honoring
   how Salesforce unions grants (a permission is granted if ANY source grants it).
2. `cluster_profiles(snapshot, threshold, metric="jaccard")` — cluster profiles by
   permission vector similarity. Return clusters, within-cluster variance, and
   crucially the specific permissions that differ within each cluster.
3. `find_sensitive_access(snapshot, patterns)` — every principal with read or edit
   on fields matching the sensitivity patterns, with affected user counts.
   Recall must be 1.0; prefer false positives to false negatives.
4. `verify_decomposition(snapshot, proposal)` — given a proposed base-profile +
   PSG structure, verify that every user's effective permission set is unchanged.
   Return per-user added/removed permissions. This must be exhaustive and exact.

Property-based tests with hypothesis where it fits, especially for
effective_permissions (idempotence, union semantics, monotonicity).

Expose 3 and 4 as MCP tools. Keep 1 and 2 internal for now.
```

**P3 — Eval harness (do this before the agent)**
```
Phase 3: fixture generator and eval harness.

`fixtures/generate.py` — synthesize org snapshots with planted ground truth:
- N profiles derived from M latent "true roles" plus controlled noise
- Deliberate redundancy: profile pairs differing by k permissions that should collapse
- Planted sensitive fields with known API names, including ones that evade
  obvious patterns (`mbr_num__c`, `dob_enc__c`)
- Planted over-privilege
- Adversarial cases: a near-redundant pair with one critical difference; an org
  where the correct answer is "do not consolidate"

Ground truth as JSON alongside each fixture. Deterministic given a seed.

`evals/run.py` — runs the agent against every fixture and scores:
sensitive-field recall (target 1.0), cluster purity vs planted roles,
privilege preservation (must be 100%), base-profile count vs optimal,
tool calls per task, tokens per task.

Output a markdown report with per-case pass/fail and a diff against the previous
run, so I can see regressions immediately. Store run history in
`evals/history/`.
```

**P4 — Agent**
```
Phase 4: an MCP client agent in `agent/` that drives the orgintel tools via the
Anthropic API.

The division of labor is deliberate and must be respected:
- Deterministic code: all clustering, set math, effective-permission computation,
  diffing, and verification.
- Model: naming proposed profiles and permission sets in the customer's
  vocabulary, writing rationale, judging whether an unmatched field name looks
  sensitive, and choosing which analysis to run given a vague request.

Add `propose_decomposition` as an MCP tool where the structure is computed by
clustering and only the naming and rationale come from the model. Every proposal
must be run through `verify_decomposition` before it is returned; if
verification fails, return the failure rather than the proposal.

Make tool error messages instructive — tell the model what to do instead, not
just what went wrong.

Run the eval suite before and after and show me the delta.
```

---

## A note on running these

Review the schema proposal in P0 carefully before letting it implement. The DuckDB schema is the decision everything else inherits, and it's the one thing that's genuinely expensive to change later. Everything else you can refactor.
