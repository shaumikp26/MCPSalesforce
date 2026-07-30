# Salesforce Org Intelligence — MCP Server + Agent

**Working name:** `orgintel`
**Goal:** Close the LLM/Python gap for FDE roles by building a tool that automates RBAC remediation — the work you already do by hand.
**Secondary goal:** A delivery accelerator that's resellable as a fixed-fee security/RBAC audit.

---

## 1. Why this project earns its keep

The FDE loop is: land in a customer's messy system → build a bespoke tool that reads their data → produce a deliverable they act on. This project *is* that loop, in a domain where you already have expert ground truth. That last part matters more than it sounds: you can tell when the agent is wrong. Almost no portfolio project has that property, and it's what makes a serious eval harness possible.

It also forces every skill on the FDE checklist without inventing artificial requirements:

| FDE skill | Where it shows up here |
|---|---|
| Python, async, typed models | httpx + pydantic + asyncio throughout |
| MCP server authoring | The tool surface itself |
| MCP client / agent orchestration | The CLI agent that drives the tools |
| Auth against enterprise systems | Salesforce JWT bearer + SFDX token reuse |
| Context engineering | 37 profiles × 4k fields blows the window instantly |
| Deterministic vs. model judgment | Clustering is math; naming and rationale are the model |
| Evals | Verifiable correctness (see §6) |
| Artifact generation | XLSX matrices, deployable metadata XML |

---

## 2. Architecture

```
┌─────────────┐    stdio/MCP    ┌──────────────────┐
│  Claude /   │◄───────────────►│  orgintel-mcp    │
│  agent CLI  │                  │  (FastMCP)       │
└─────────────┘                  └────────┬─────────┘
                                          │
                        ┌─────────────────┼─────────────────┐
                        ▼                 ▼                 ▼
                 ┌────────────┐   ┌──────────────┐   ┌────────────┐
                 │ SF clients │   │ local cache  │   │ analyzers  │
                 │ REST/Tool/ │   │  DuckDB      │   │ (pure fns) │
                 │ Metadata   │   │  snapshot.db │   │ no I/O     │
                 └────────────┘   └──────────────┘   └────────────┘
```

**The single most important design rule: the model never sees raw API output.**

A mid-size org has ~50k `FieldPermissions` rows. Dumping those into context is both impossible and pointless. Every tool returns either an aggregate, a diff, or a bounded slice. The snapshot lands in DuckDB; tools query DuckDB; the model sees answers.

This is the thing to talk about in interviews. "I moved the join into the database and returned summaries" is a more convincing sentence than anything about prompt engineering.

### Layers

- **`clients/`** — thin async wrappers over Salesforce REST, Tooling, and Metadata APIs. No business logic.
- **`store/`** — DuckDB snapshot: `profiles`, `permission_sets`, `psg_components`, `object_perms`, `field_perms`, `setup_entity_access`, `assignments`, `users`. One snapshot per `(org_id, taken_at)` so you can diff across time.
- **`analysis/`** — pure functions. No network, no DB, no model. Fully unit-testable. This is where clustering, effective-permission computation, and diffing live.
- **`server.py`** — FastMCP tool definitions. Thin. Validates input, calls analysis, shapes output for a model.
- **`agent/`** — an MCP *client* that runs the tool loop. Proves you understand both sides of the protocol.

### Auth

Support three, in this order of implementation ease:

1. **SFDX CLI reuse** (`sf org display --json --target-org <alias>`) — pull the access token from an already-authenticated org. Zero setup, perfect for consulting. Build this first.
2. **JWT bearer flow** — connected app + certificate, no user interaction. This is what a real deployment uses; implement it second so you can talk about it credibly.
3. **Username/password + security token** — sandbox only, gated behind an env flag.

### Safety posture

Read-only by default. Any tool that writes or deploys requires the server to be launched with `--allow-write`, and deployment tools always run `sf project deploy start --dry-run` first and return the validation result rather than committing. Production orgs additionally require `ORGINTEL_CONFIRM_PROD=<org_id>`.

Bake this in from day one. "I designed the blast radius before I designed the features" is an FDE answer.

---

## 3. Tool surface

Design tools for a model, not as a mirror of the Salesforce API. Fewer, higher-level, well-described.

### Tier 1 — acquisition

| Tool | Returns |
|---|---|
| `snapshot_org(org_alias, scope=["profiles","permsets","assignments","field_perms"])` | Summary stats only: counts, timing, snapshot_id. Never the data. |
| `list_snapshots()` | Available snapshots with org, timestamp, row counts |
| `describe_object(api_name)` | Field list with types and a `sensitivity_guess` flag |
| `soql_query(query, max_rows=200)` | Read-only, `SELECT`-only parser guard, hard row cap, columns truncated |

### Tier 2 — analysis (the actual value)

| Tool | Returns |
|---|---|
| `list_profiles(include_user_counts=True)` | Profile name, license, user count, permission cardinality. Sorted by users desc. |
| `permission_matrix(principals, scope, format="compact")` | Object or field CRUD matrix across profiles/perm sets, run-length compressed |
| `permission_diff(a, b)` | Symmetric difference between any two principals — this is the workhorse |
| `cluster_profiles(threshold=0.85, metric="jaccard")` | Deterministic clustering over permission vectors. Returns clusters + within-cluster variance + the specific permissions that differ. |
| `find_sensitive_access(patterns=[...])` | Every principal with read/edit on fields matching SSN/DOB/account-number/comp patterns, plus user counts. Recall here must be 1.0. |
| `over_privilege_report(days=90)` | Permissions granted but unused, joined against last-login and (if available) Event Monitoring |
| `propose_decomposition(profile_ids, target_base_count=None)` | Candidate thin base profile + PSG structure. Math picks the split; the model names things and writes rationale. |
| `verify_decomposition(proposal)` | **Formal check**: does every user's effective permission set stay identical? Returns per-user added/removed permissions. |

### Tier 3 — artifacts

| Tool | Returns |
|---|---|
| `export_matrix_xlsx(scope, path)` | The sensitive-field access workbook, formatted |
| `emit_metadata(proposal, path)` | Deployable `.permissionset` / `.permissionsetgroup` / `.profile` XML in an SFDX source tree |
| `validate_deployment(path, org_alias)` | Runs a deploy dry-run, returns component failures |
| `render_plan(proposal, format="md")` | Migration plan with sequencing, assignment steps, rollback |

**`verify_decomposition` is the crown jewel.** Correctness of a permission refactor is *formally checkable* — the effective permission set of every user must be unchanged (or changed only in explicitly approved ways). That turns a fuzzy "did the LLM do a good job" question into a boolean. Very few agent projects can say that. Lead with it.

---

## 4. Where the model belongs (and where it doesn't)

Be deliberate here; it's an interview differentiator.

**Deterministic — no model:**
- Clustering, set math, effective-permission computation
- Diffing, matrix generation, XML emission
- The verification check

**Model:**
- Naming proposed profiles and permission sets in the customer's vocabulary
- Writing the rationale and the stakeholder-facing plan
- Judging whether a field *looks* sensitive when patterns miss it (`acct_num_c`, `member_ssn_enc`)
- Deciding which analysis to run next given a vague ask ("this org feels bloated")
- Interpreting cluster output into business roles

**The pattern to internalize:** the model orchestrates and narrates; the code computes and verifies. When you can point to a specific place where you *removed* a model call and replaced it with math, that's the story.

---

## 5. Context engineering notes

Problems you'll actually hit, and the intended answers:

- **Snapshot too large** → aggregate in DuckDB, never return rows. Tools return ≤ ~2k tokens by design; add an explicit `token_budget` guard that truncates and tells the model it truncated.
- **Matrix explosion** → run-length encode. `"CRUD"` for 40 consecutive objects beats 40 rows. Include a legend.
- **Agent looping** → cap tool calls per turn, and make error messages instructive (`"soql_query rejected: DML not permitted. Use snapshot_org then permission_matrix."`) rather than bare failures. Good error text is prompt engineering.
- **Multi-step drift** → have the agent write intermediate findings to a scratchpad file and re-read, rather than carrying everything in context.

---

## 6. Eval harness — build this, not just the demo

### Fixture generator

You can't get 20 real orgs, so synthesize them. Write `fixtures/generate.py` that emits org snapshots with **planted ground truth**:

- N profiles built from M latent "true roles" plus controlled noise (a few users with extra perms)
- Deliberate redundancy: two profiles that differ by 3 permissions and should collapse
- Planted sensitive fields with known names
- Planted over-privilege: perms assigned to users who never use the object
- Adversarial cases: a profile that *looks* redundant but has one critical difference; a field named innocuously that is sensitive; an org where the correct answer is "don't consolidate"

Ground truth ships alongside each fixture as JSON.

### Metrics

| Metric | Target | Why |
|---|---|---|
| Sensitive-field recall | **1.0** | Missing an SSN field is a security incident. Precision can be mediocre; recall cannot. |
| Cluster purity vs. planted roles | > 0.9 | Tests the deterministic core |
| Privilege preservation | **100%** | `verify_decomposition` on every proposal. Zero users gain or lose access unintentionally. |
| Base profile count vs. optimal | ± 1 | Tests judgment, not just math |
| Tool calls per task | Track, minimize | Efficiency = cost = a real FDE concern |
| Tokens per task | Track | Same |
| Deploy dry-run pass rate | 1.0 | Generated XML must actually be valid |

### Harness

`evals/run.py` — loads fixtures, runs the agent against each, scores, writes a report with per-case pass/fail and a diff against the previous run. Wire it into CI. Every prompt change reruns it.

**This is the highest-signal artifact in the whole project.** A candidate who opens a laptop and shows a regression report — "prompt v3 improved clustering but dropped sensitive-field recall to 0.94, so I reverted and moved the pattern match into code" — is instantly in a different category than one who demos a chat UI.

---

## 7. Build phases

**P0 — Protocol warm-up (weekend).** FastMCP server, SFDX token auth, three tools: `soql_query`, `describe_object`, `list_profiles`. Connect it to Claude Desktop, query a scratch org, watch it work. Ship nothing else until this is real.

**P1 — Snapshot + store (1–2 weeks).** Bulk pull profiles/perm sets/assignments/field perms into DuckDB. `permission_matrix` and `permission_diff`. This is where you'll first hit the context wall — good.

**P2 — Analysis core (1–2 weeks).** Clustering, effective-permission computation, `find_sensitive_access`, `verify_decomposition`. Pure functions, heavily unit-tested. No model involvement yet.

**P3 — Eval harness (1 week).** Fixture generator + metrics + report. Do this *before* the agent, so the agent is developed against a scoreboard rather than vibes.

**P4 — Agent (1–2 weeks).** MCP client, tool loop, system prompt, `propose_decomposition` with model-written naming and rationale. Iterate against evals.

**P5 — Artifacts + polish (1 week).** XLSX export, metadata emission, deploy dry-run, migration plan rendering. End-to-end demo: point at an org, get a deployable remediation package.

Roughly 6–9 weeks of evenings. P0–P3 alone is already interview-viable.

---

## 8. Interview artifacts to produce along the way

Don't leave these to the end; they're the deliverable as much as the code is.

1. **A 3-minute demo** — org in, remediation package out
2. **The eval report**, with at least one documented regression you caught and fixed
3. **A written design note** on the context problem (~1 page) — the DuckDB decision and what you tried first
4. **A "where I removed the LLM" note** — which model calls you replaced with deterministic code and why
5. **The safety design** — read-only default, dry-run gate, prod confirmation

---

## 9. Commercialization paths

- **Internal accelerator at Accellor** — cuts RBAC discovery from weeks to days. Easiest sell; you own the reference implementation.
- **Fixed-fee security audit offering** — "Salesforce permission health assessment," 1–2 week engagement, largely automated.
- **Standalone product** — permission sprawl is an expensive unsolved problem in the ecosystem, and org-health tooling is a real category. The MCP-native angle is currently underserved.
- **Open-source the MCP server, sell the analysis** — server is the credential and the funnel; the decomposition engine and eval suite stay closed.

Sanitization is non-negotiable if you use real client structures. Fixtures should be synthetic from the start so this never becomes a question.

---

## 10. Explicit non-goals

- Not a chatbot. There is no chat UI.
- Not agentic everywhere. If a deterministic function can do it, it does.
- Not a general Salesforce assistant. Scope is permissions and access, deeply.
- Not writing to production orgs in v1. Dry-run only.
