# orgintel — Phase 1 Design for Review

Scope: DuckDB schema + pydantic response models for the six P1 tools. No implementation
until this is signed off, per the bootstrap prompt.

**Status:** validated read-only against `appfoliosteph` (AppFolio, Inc. sandbox, Unlimited
Edition, 1,195 active users). See §0 for what the real org changed.

**Two hard constraints, enforced as mechanism rather than policy:**
- **No DML or metadata deploy against any org, ever** — transport-level route
  allowlist, §5.
- **No personal identifiers are ever persisted** — the columns do not exist, §2.7.

---

## 0. Measured against a real org

| | spec assumed | actual |
|---|---|---|
| Profiles | — | 158 |
| Permission sets (Regular) | — | 527 |
| Permission set groups | — | 26, all `Updated` |
| Muting permission sets | — | 0 |
| Active users | — | 1,195 |
| ObjectPermissions | — | 39,954 |
| **FieldPermissions** | **~50,000** | **857,322** |
| SetupEntityAccess | — | 380,900 |

Total ≈ 1.3M rows. At ~25 tokens/row a raw snapshot is **~21M tokens — about 100× a
200k context window.** That is the measured version of the central constraint, and it
belongs in the design note verbatim.

Three consequences, folded into the sections below:

1. **Bulk API 2.0 is required in P1**, not a later seam (§2.6). REST `queryMore` is a
   *serial* locator chain — 429 sequential round trips for FieldPermissions alone. The
   bounded semaphore parallelizes across tables and cannot help within one.
2. **SetupEntityAccess needs a scope default** (§2.3). 84% of it is `ApexClass` and 12%
   is `ApexPage` — 95% noise for RBAC work.
3. **The `permission_diff` field grouping is load-bearing, not an optimization** (§3.6).
   The largest principals carry 11k–14.5k field perms each; the top two profiles diffed
   compare ~29,000 rows.

Two schema decisions the org confirmed outright:

- Profile-owned permission sets have machine names — the real values here are
  `X00e8000000184N4_261_02_49_20_1` and `X00eQi00000ewiWJIAY`. Keying public identity to
  `Profile.Id` (§2.2) is not a nicety; the alternative renders every profile in every
  report as garbage.
- PSG assignment double-counting is real but quiet: 163 of 16,590 assignments (~1%)
  carry a `PermissionSetGroupId`. Enough to skew a "most-assigned permission set"
  ranking, not enough to notice.

---

## 1. The one modeling decision everything else inherits

**In Salesforce, a Profile is a Permission Set.** Every profile has a shadow
`PermissionSet` row with `IsOwnedByProfile = true` and `ProfileId` populated.
`ObjectPermissions.ParentId` and `FieldPermissions.ParentId` *always* point at a
PermissionSet — never at a Profile. There is no such thing as a permission attached
directly to a profile.

So the schema has **one `principals` table**, not separate profile/permset/psg tables.
Everything that can hold permissions is a row in it, discriminated by `kind`. This is
what makes `permission_diff(profile_a, permset_b)` a single code path instead of four,
and it's what makes clustering in P2 trivial — every principal is already the same
shape of vector.

`PermissionSet.Type` in the API is the discriminator:

| SF `Type` | our `kind` | notes |
|---|---|---|
| `Profile` | `profile` | the shadow permset; carries `profile_id` |
| `Regular` | `permission_set` | ordinary custom perm set |
| `Standard` | `permission_set` | Salesforce-managed |
| `Session` | `permission_set` | session-activated |
| `Group` | `psg_aggregate` | the computed rollup permset behind a PSG |
| `Muting` | `muting` | **subtracts** permissions from a PSG |

Muting permission sets are the trap. They are permission sets whose grants mean
"remove this", and if the schema doesn't distinguish them, P2's
`effective_permissions` computes union semantics over them and silently returns wrong
answers — for a security tool that is the worst possible failure mode. `kind` is
carried from day one even though P1 never resolves a PSG.

**Second gotcha, also baked in now:** `PermissionSetGroup.Status` ∈
`Updated | Outdated | Updating | Failed`. If a group is `Outdated`, its aggregate
permset does not reflect its components. We store `status` and every tool that touches
a PSG must surface a warning rather than quietly reporting stale access.

---

## 2. DuckDB schema

Storage: a single file, default `~/.orgintel/snapshots.db`, overridable via
`ORGINTEL_DB`. One file (not per-org) because cross-org comparison — "does the
Chevron org have the same sprawl pattern as Bedrock" — is a real consulting question
and a JOIN is cheaper than a federated read. DuckDB is single-writer; the MCP server
is a single process, so that's fine, and read paths open `read_only=True` so an
`evals/run.py` can read a snapshot while the server holds it.

`snapshot_id` is a ULID (sortable, no coordination) and is the first column of every
primary key.

Written as SQL migration files under `src/orgintel/store/migrations/0001_init.sql`,
applied by a runner tracking:

```sql
CREATE TABLE schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       VARCHAR NOT NULL,
  checksum   VARCHAR NOT NULL,   -- sha256 of file; refuse to run if an applied file changed
  applied_at TIMESTAMPTZ NOT NULL
);
```

### 2.1 Provenance

```sql
CREATE TYPE snapshot_status AS ENUM ('running','complete','partial','failed');

CREATE TABLE snapshots (
  snapshot_id   VARCHAR PRIMARY KEY,
  org_id        VARCHAR NOT NULL,          -- 18-char
  org_alias     VARCHAR,                   -- SFDX alias used; not stable, informational
  instance_url  VARCHAR NOT NULL,
  is_sandbox    BOOLEAN,
  api_version   VARCHAR NOT NULL,
  scope         VARCHAR[] NOT NULL,        -- what was requested
  status        snapshot_status NOT NULL,
  taken_at      TIMESTAMPTZ NOT NULL,
  completed_at  TIMESTAMPTZ,
  tool_version  VARCHAR NOT NULL           -- orgintel version that wrote it
);

-- per-table provenance: this table IS the payload of snapshot_org's response
CREATE TABLE snapshot_tables (
  snapshot_id VARCHAR NOT NULL,
  table_name  VARCHAR NOT NULL,
  row_count   BIGINT  NOT NULL,
  api_calls   INTEGER NOT NULL,            -- pagination round trips; feeds cost story
  elapsed_ms  INTEGER NOT NULL,
  error       VARCHAR,                     -- non-null => partial snapshot
  PRIMARY KEY (snapshot_id, table_name)
);
```

`status = 'partial'` matters: FieldPermissions on a big org can time out. A partial
snapshot must be usable but must be *loudly* partial, because "I found no SSN access"
computed over a truncated table is a lie. Every analysis tool reads `snapshot_tables`
and refuses (or warns hard) when its input table errored.

### 2.2 Principals

```sql
CREATE TYPE principal_kind AS ENUM
  ('profile','permission_set','psg_aggregate','muting','permission_set_group');

CREATE TABLE principals (
  snapshot_id        VARCHAR NOT NULL,
  principal_id       VARCHAR NOT NULL,     -- PermissionSet.Id, or PSG.Id for the group row
  kind               principal_kind NOT NULL,
  api_name           VARCHAR NOT NULL,     -- PermissionSet.Name / PSG.DeveloperName
  label              VARCHAR,              -- Label / MasterLabel
  description        VARCHAR,
  namespace_prefix   VARCHAR,              -- non-null => managed package, usually not editable
  is_custom          BOOLEAN,
  profile_id         VARCHAR,              -- kind='profile' only: the Profile.Id
  license_id         VARCHAR,
  license_name       VARCHAR,              -- denormalized; avoids a join on every tool
  user_type          VARCHAR,              -- Standard, PowerPartner, CsnOnly, ...
  psg_status         VARCHAR,              -- kind in (psg_aggregate, permission_set_group)
  PRIMARY KEY (snapshot_id, principal_id)
);
```

A PSG produces **two** rows: the group itself (`permission_set_group`, id = PSG.Id) and
its aggregate permset (`psg_aggregate`, id = PermissionSet.Id where Type='Group').
They're linked by `psg_components`. Both are needed — users are assigned to the group,
permissions hang off the aggregate.

`profile_id` is kept so a user can say `permission_diff(a="00e...")` with a Profile Id
from a Setup URL and we resolve it. **Public identity is the profile's own Id**; the
shadow permset Id is an implementation detail we never surface.

```sql
CREATE TABLE psg_components (
  snapshot_id       VARCHAR NOT NULL,
  group_id          VARCHAR NOT NULL,      -- PermissionSetGroup.Id
  permission_set_id VARCHAR NOT NULL,      -- component (may be kind='muting')
  PRIMARY KEY (snapshot_id, group_id, permission_set_id)
);
```

### 2.3 Permission facts

Object permissions — six booleans, plus a bitmask. The bitmask is not premature: P2's
Jaccard over ~40k (principal, object) pairs is an order of magnitude cheaper on a
`UTINYINT` than on six BOOLEANs, and it makes "these two rows are identical" a single
integer compare.

```sql
CREATE TABLE object_perms (
  snapshot_id    VARCHAR NOT NULL,
  parent_id      VARCHAR NOT NULL,         -- -> principals.principal_id (a permset)
  sobject_type   VARCHAR NOT NULL,
  p_create       BOOLEAN NOT NULL,
  p_read         BOOLEAN NOT NULL,
  p_edit         BOOLEAN NOT NULL,
  p_delete       BOOLEAN NOT NULL,
  p_view_all     BOOLEAN NOT NULL,
  p_modify_all   BOOLEAN NOT NULL,
  perm_mask      UTINYINT NOT NULL,        -- C=1 R=2 E=4 D=8 VA=16 MA=32
  PRIMARY KEY (snapshot_id, parent_id, sobject_type)
);

CREATE TABLE field_perms (
  snapshot_id    VARCHAR NOT NULL,
  parent_id      VARCHAR NOT NULL,
  sobject_type   VARCHAR NOT NULL,
  field_name     VARCHAR NOT NULL,         -- bare name; SF's Field is "Account.SSN__c", split on ingest
  p_read         BOOLEAN NOT NULL,
  p_edit         BOOLEAN NOT NULL,
  perm_mask      UTINYINT NOT NULL         -- R=1 E=2
);
CREATE INDEX ix_field_perms_parent ON field_perms (snapshot_id, parent_id, sobject_type);
CREATE INDEX ix_field_perms_field  ON field_perms (snapshot_id, sobject_type, field_name);
```

**Deliberately no PRIMARY KEY on `field_perms`.** It's the 50k–500k row table and
DuckDB's PK is an ART index built row-at-a-time on insert — it measurably slows the
bulk load and costs memory, for a uniqueness guarantee Salesforce already provides.
Two plain indexes cover both access patterns (by principal, by field). Snapshots are
append-only and never updated in place, so there is nothing to conflict.

**Critical semantic to encode in the analysis layer, not the schema:** absence of a
`field_perms` row means *no access*, and Salesforce only creates rows for
*permissionable* fields — required fields, master-detail, formula, and system fields
have no rows at all and are always readable. A naive diff reports "B is missing 340
fields" when B simply has no grants. The diff function must intersect against the
field catalog, and must distinguish "no row" from "row with read=false".

System permissions are tall, not wide:

```sql
CREATE TABLE system_perms (
  snapshot_id VARCHAR NOT NULL,
  parent_id   VARCHAR NOT NULL,
  perm_name   VARCHAR NOT NULL,            -- 'ModifyAllData' (the Permissions* prefix stripped)
  granted     BOOLEAN NOT NULL,
  PRIMARY KEY (snapshot_id, parent_id, perm_name)
);
```

Salesforce exposes ~180 of these as boolean *columns* on PermissionSet, and adds more
every release. Modeling them as columns means a schema migration three times a year
forever. Tall means the ingest describes `PermissionSet`, takes every field matching
`^Permissions`, chunks them into SOQL selects (you cannot `SELECT *`), and unpivots.
New release, new permission, zero migration. Only `granted = true` rows are stored.

```sql
CREATE TABLE setup_entity_access (
  snapshot_id       VARCHAR NOT NULL,
  parent_id         VARCHAR NOT NULL,
  setup_entity_id   VARCHAR NOT NULL,
  setup_entity_type VARCHAR NOT NULL,      -- ApexClass, CustomPermission, ConnectedApplication, TabSet...
  setup_entity_name VARCHAR,               -- resolved where cheap; null otherwise
  PRIMARY KEY (snapshot_id, parent_id, setup_entity_id)
);
```

**Scope-filtered by default.** Measured distribution on the AppFolio org:

| SetupEntityType | rows | in default scope |
|---|---|---|
| ApexClass | 318,888 | no |
| ApexPage | 44,431 | no |
| CustomEntityDefinition | 10,674 | yes |
| TabSet | 5,664 | yes |
| ConnectedApplication | 565 | yes |
| CustomPermission | 436 | yes |
| everything else | ~240 | yes |

Nobody makes an RBAC decision based on which of ~3,000 Apex classes a profile can
invoke. Excluding Apex by default cuts this table from 380,900 to ~17,600 — a 95%
reduction, and the whole snapshot from 1.3M to ~935k rows. Apex remains available via
`scope=["setup_entity_access:apex"]` because *execute-anonymous-adjacent* access is a
real security question, just not an RBAC-decomposition one. The default set lives in
the same YAML config as the sensitivity patterns.

### 2.4 Users and assignments

```sql
-- NO username, name, or email column exists. See §2.7 — this is a hard constraint,
-- not a default, and there is deliberately no flag that turns it off.
CREATE TABLE users (
  snapshot_id     VARCHAR NOT NULL,
  user_id         VARCHAR NOT NULL,        -- opaque pointer; required for joins
  profile_id      VARCHAR NOT NULL,
  user_type       VARCHAR,                 -- Standard, PowerPartner, CsnOnly, ...
  is_active       BOOLEAN NOT NULL,
  last_login_date TIMESTAMPTZ,             -- null = never logged in; feeds P2 over-privilege
  created_date    TIMESTAMPTZ,
  -- derived at the client boundary from the username, which is then discarded:
  is_service_account BOOLEAN NOT NULL,     -- username matched integration/api/svc/system patterns
  PRIMARY KEY (snapshot_id, user_id)
);

CREATE TABLE assignments (
  snapshot_id       VARCHAR NOT NULL,
  assignment_id     VARCHAR NOT NULL,
  assignee_id       VARCHAR NOT NULL,
  permission_set_id VARCHAR NOT NULL,      -- always populated
  group_id          VARCHAR,               -- non-null => this is a PSG assignment
  expiration_date   TIMESTAMPTZ,
  PRIMARY KEY (snapshot_id, assignment_id)
);
```

Counting gotcha, encoded here: assigning a user to a PSG creates **one**
`PermissionSetAssignment` with `PermissionSetGroupId` set *and* `PermissionSetId`
pointing at the group's aggregate permset. Naive `COUNT(*) GROUP BY permission_set_id`
double-counts group assignments as direct permset assignments. Every user-count query
must filter `group_id IS NULL` for direct assignment counts.

`is_service_account` is the one thing the discarded username was genuinely needed for:
in P2, an integration user with ModifyAllData and no interactive logins is a *false
positive* for over-privilege. Deriving the boolean at ingest and dropping the source
string keeps that analysis working with nothing identifying on disk.

### 2.5 Field catalog (describe cache)

```sql
CREATE TABLE field_catalog (
  org_id            VARCHAR NOT NULL,
  sobject_type      VARCHAR NOT NULL,
  field_name        VARCHAR NOT NULL,
  label             VARCHAR,
  data_type         VARCHAR,
  length            INTEGER,
  is_custom         BOOLEAN,
  is_encrypted      BOOLEAN,
  is_permissionable BOOLEAN,               -- resolves the "no row" ambiguity above
  is_nillable       BOOLEAN,
  fetched_at        TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (org_id, sobject_type, field_name)
);
```

Keyed by `org_id`, **not** `snapshot_id` — schema changes on a different cadence than
permissions and re-describing 200 objects per snapshot is wasteful. `fetched_at` drives
a TTL. `is_permissionable` is the field that lets `permission_diff` avoid the false
"340 missing fields" report.

Sensitivity is *not* stored here — it's derived at read time from the YAML pattern
list, so tuning patterns doesn't require a re-fetch.

### 2.6 Cross-cutting ingest rules

- **Normalize every Id to 18 characters on ingest.** SOQL returns 18, but user input,
  Setup URLs, and exported reports are routinely 15-char. Mixed widths mean silent
  join misses. One `to_18(id)` helper at the client boundary.
- All timestamps stored as `TIMESTAMPTZ` in UTC.
- Pagination via `nextRecordsUrl` until absent (the 2000-row batch cap is a *batch*
  size, not a result cap — the failure mode is silently taking the first page).
- Bounded `asyncio.Semaphore` across the fetch fan-out, default 5, plus retry on
  `REQUEST_LIMIT_EXCEEDED` with backoff. Salesforce API limits are a shared org
  resource; hammering a client's production org during an audit is a career event.
- Aggregate results can be null — the real org returned `{"Type": "Standard", "count": null}`
  from a `GROUP BY`. Coalesce; never assume an aggregate column is an integer.

### Two fetch strategies, chosen per table

Measured: ~2.4s per 2,000-row page through the CLI, ~0.8s realistic for raw httpx.

| table | rows | strategy |
|---|---|---|
| `field_perms` | 857,322 | Bulk API 2.0 |
| `setup_entity_access` | ~17,600 scoped (380,900 raw) | Bulk 2.0 if unscoped, else REST |
| `object_perms` | 39,954 | REST, 20 pages |
| `assignments` | 16,590 | REST, 9 pages |
| everything else | < 2,000 | REST, single page |

**Why REST cannot carry `field_perms`:** `nextRecordsUrl` is a serial query-locator
chain. 429 sequential round trips ≈ 6–10 minutes of pure latency on one table, and no
amount of concurrency helps *within* a single locator. The semaphore parallelizes across
tables; this is the case it can't touch.

**Bulk 2.0 path:** create a query job, poll to `JobComplete`, then page results with
`maxRecords` following the `Sforce-Locator` header. Results come back as CSV.

**Fallback if Bulk is unavailable** (permissions, or an org with Bulk disabled): shard
the REST query by `SobjectType` — the top objects here are Opportunity 40,895,
ValuePlus__c 37,329, Account 36,948, Contact 35,844. Sharding converts one serial chain
into N independent ones that the existing semaphore *can* parallelize. Same interface,
so the strategy is swappable.

**Bulk CSV goes straight into DuckDB and never becomes Python objects.** The client
streams each result chunk to a temp file and returns *paths*; `store/` ingests with
`INSERT INTO field_perms SELECT ... FROM read_csv(?)`. This keeps the layering intact
(clients still touch no DB, store still touches no network) while avoiding 857k dict
allocations. CSV types are all strings, so booleans need explicit `'true'` casts in the
SELECT — cheap in SQL, and the cast lives with the schema where it belongs.

### 2.7 No personal identifiers, anywhere

**Constraint: `orgintel` never persists a name, email address, username, or phone
number.** Not redacted-by-default, not behind a flag — the column does not exist and no
option turns it on. An unsafe path that cannot be enabled is worth more than a safe
default, and "the feature isn't there" is a much shorter answer to a client security
review than "it's off by default."

The store already contained the *smallest* version of this problem. Three others matter
more:

**1. `users` (§2.4)** — `username`/`name`/`email` are gone. `Email` is not even selected
by the ingest query. `Username` is selected solely to derive `is_service_account` at the
client boundary, and the string is dropped before it reaches `store/`.

**2. `soql_query` is the real leak.** It's a live passthrough: `SELECT Name, Email FROM
User` returns 200 real people straight into the model's context, and in P4 that context
goes to an external API. The store being clean is irrelevant if the query tool ships PII
over the wire. So `soql_query` gets a **response-side redaction pass**: a configured
identifier denylist (`Name`, `FirstName`, `LastName`, `Email`, `Username`, `Phone`,
`MobilePhone`, `Street`, `Alias`, `CommunityNickname`, and any field the catalog marks
encrypted) is masked to `<redacted:Email>` in `QueryResult`, with a warning naming the
masked columns. The query still runs and the row *shape* is still visible, which is what
the model actually needs.

**3. Artifacts (P5).** `export_matrix_xlsx` and `render_plan` inherit the same rule.
A remediation workbook needs "14 users on this profile," never a roster.

**How a deliverable names actual people:** it re-resolves user Ids against the live org
at render time, in the operator's session, and the names exist only in the generated
document. Nothing identifying is written to `snapshots.db`.

`user_id` is retained — it's an opaque org-scoped pointer required for every join, and
re-identifying it demands live credentials for that org, which the operator already has.
Worth being precise in the README rather than claiming anonymization: this is
**pseudonymous**, and the honest phrasing is "the local store holds no direct
identifiers; re-identification requires authenticated access to the source org."

The nice side effect: the fixture generator in P3 doesn't need a sanitization step,
because there is no identifying field for a fixture to accidentally carry.

---

## 3. Pydantic response models

### 3.1 Shared envelope — the token budget made structural

The central constraint ("the model never sees raw output") is enforced by a type every
response carries, not by discipline:

```python
class Budget(BaseModel):
    """Present on every tool response. Truncation is always disclosed."""
    truncated: bool = False
    shown: int
    total: int
    est_tokens: int
    narrow_with: str | None = None   # actionable next call, not an apology

class ToolResponse(BaseModel):
    budget: Budget
    warnings: list[str] = []         # partial snapshots, Outdated PSGs, stale cache
```

`narrow_with` is the piece that matters: a truncated response that says
`"showing 50 of 412 profiles; call list_profiles(min_user_count=5) or filter by license"`
keeps the agent moving. A bare truncation makes it loop. Every truncation site must
supply one — I'd enforce it with a validator that rejects `truncated=True` with
`narrow_with=None`.

### 3.2 `snapshot_org -> SnapshotSummary`

```python
class TableStat(BaseModel):
    table: str
    rows: int
    api_calls: int
    elapsed_ms: int
    error: str | None = None

class SnapshotSummary(ToolResponse):
    snapshot_id: str
    org_id: str
    org_alias: str | None
    instance_url: str
    is_sandbox: bool
    api_version: str
    status: Literal["complete", "partial", "failed"]
    taken_at: datetime
    elapsed_ms: int
    tables: list[TableStat]
    next_steps: list[str]    # e.g. "list_profiles(snapshot_id=...)"
```

Statistics only — no permission rows ever cross this boundary. ~400 tokens for any org
size, which is the whole point. `api_calls` is there because "tool calls and tokens per
task" is a tracked eval metric and cost is an FDE concern.

### 3.3 `list_snapshots -> SnapshotList`

```python
class SnapshotInfo(BaseModel):
    snapshot_id: str
    org_id: str
    org_alias: str | None
    taken_at: datetime
    status: Literal["complete", "partial", "failed"]
    total_rows: int
    principal_count: int
    user_count: int

class SnapshotList(ToolResponse):
    snapshots: list[SnapshotInfo]   # newest first
```

### 3.4 `list_profiles -> ProfileSummaryTable`

```python
class ProfileSummary(BaseModel):
    profile_id: str            # Profile.Id, not the shadow permset id
    name: str
    license_name: str | None
    user_count: int
    active_user_count: int
    object_perm_count: int
    field_perm_count: int
    system_perm_count: int
    has_modify_all_data: bool  # cheap, and it's the first thing anyone asks

class ProfileSummaryTable(ToolResponse):
    snapshot_id: str
    profiles: list[ProfileSummary]     # sorted by user_count desc
    total_profiles: int
    unassigned_profiles: int           # zero users — the consolidation shortlist
```

`unassigned_profiles` and `has_modify_all_data` are the two facts that start every real
RBAC conversation, so they're precomputed rather than requiring follow-up calls.
40 profiles ≈ 1.2k tokens; the cap trips around 60 rows.

### 3.5 `describe_object -> ObjectDescription`

```python
class FieldInfo(BaseModel):
    api_name: str
    label: str | None
    data_type: str
    is_custom: bool
    is_encrypted: bool
    is_permissionable: bool
    sensitivity_guess: bool
    matched_patterns: list[str] = []   # which YAML rules fired — auditable, not a black box

class ObjectDescription(ToolResponse):
    api_name: str
    label: str | None
    is_custom: bool
    field_count: int
    sensitive_field_count: int
    fields: list[FieldInfo]
```

`matched_patterns` exists so a false positive is debuggable and so the P4 model can
reason about *why* something matched. Truncation orders sensitive fields first — if we
can only show 100 of 800 fields, the SSN field is in the 100. Patterns live in
`config/sensitivity.yaml` with `name` / `pattern` / `severity` / `applies_to`.

### 3.6 `permission_diff -> PermissionDiff` — the hard one

Naive output is one row per differing field: two profiles on a wide org differ by
thousands of fields and blow the window on the tool that's supposed to be the workhorse.

The compression: **group differing fields by their (a_perm, b_perm) signature.**
"47 fields where A has Read+Edit and B has nothing" is one object, not 47 rows — and it
is *more* useful to a human, because that shape is exactly what a permission set should
become.

```python
class PrincipalRef(BaseModel):
    id: str
    kind: Literal["profile", "permission_set", "permission_set_group"]
    name: str
    label: str | None

class FieldDiffGroup(BaseModel):
    a_perm: str          # "RE" | "R" | "-"
    b_perm: str
    field_count: int
    sample_fields: list[str]     # capped at 10
    all_permissionable: bool     # true => "every permissionable field on this object"

class ObjectDiff(BaseModel):
    sobject_type: str
    a_object_perm: str           # "CRED" style, "-" for none
    b_object_perm: str
    object_perm_differs: bool
    field_groups: list[FieldDiffGroup]
    fields_identical: int

class PermissionDiff(ToolResponse):
    snapshot_id: str
    a: PrincipalRef
    b: PrincipalRef
    summary: DiffSummary          # counts: objects only-A / only-B / differing / identical
    object_diffs: list[ObjectDiff]        # sorted by magnitude of difference
    system_perms_only_a: list[str]
    system_perms_only_b: list[str]
    setup_access_only_a: list[SetupEntityDiff]
    setup_access_only_b: list[SetupEntityDiff]
    legend: dict[str, str]        # {"C":"Create","R":"Read",...} — one line, buys clarity
```

Objects where both principals are identical collapse into `summary.identical_objects: 312`
and are omitted entirely. On a realistic pair this lands in 800–1500 tokens.

**P1 scope limit, stated explicitly:** `permission_diff` compares a profile or a single
permission set. Diffing a PSG requires union-minus-muting resolution — that's
`effective_permissions` in P2. In P1, passing a PSG returns an instructive error naming
the phase-2 tool rather than a wrong answer.

### 3.7 `soql_query -> QueryResult`

```python
class QueryResult(ToolResponse):
    query: str                   # the query as executed after normalization
    columns: list[str]
    rows: list[list[str | None]] # positional; column names are not repeated per row
    row_count: int
    total_size: int              # SF's totalSize — how much was NOT returned
    truncated_columns: list[str] # which text columns were clipped
    redacted_columns: list[str]  # identifier columns masked per §2.7
```

Rows are positional arrays, not dicts — repeating keys on every row is pure token waste
at 200 rows. Guard: parse with `sqlglot`, require exactly one statement, require
`SELECT`, reject any DML/DDL keyword, reject `FOR UPDATE`, require an explicit field
list, hard-cap `max_rows` at 200, and clip text values past ~200 chars. Rejections
return `"soql_query rejected: DML not permitted. To inspect permissions use
snapshot_org then permission_diff."` — the error text is prompt engineering.

---

## 4. Layering consequences

- `analysis/` gets plain dataclasses (`PrincipalPermissions`, `FieldGrant`), never a
  DuckDB connection and never a pydantic response model. The diff *algorithm* is a pure
  function over two dataclasses; `server.py` shapes its output into `PermissionDiff`.
  That keeps P2's property tests (idempotence, union semantics, monotonicity) free of
  serialization concerns.
- `clients/` returns raw dicts and knows nothing about DuckDB.
- `store/` knows nothing about MCP.
- The `@requires_write` decorator and `--allow-write` flag ship in P1 with **zero**
  tools using them, so the guard is proven before there is anything dangerous to guard.

---

## 5. Read-only enforcement — no DML, ever

**Constraint: `orgintel` never issues an insert, update, delete, upsert, or metadata
deploy against any org.** This holds for the whole project, not just P1, and it is
enforced at the transport layer so that no bug in a higher layer can produce a write.

### The allowlist is on (method, path) — not on HTTP verb

The obvious guard is "GET only." It's wrong: **Bulk API 2.0 query requires
`POST /jobs/query`** to create the job. A verb-based guard either breaks the §2.6 ingest
path or gets disabled the first time someone hits it. So the transport carries an
explicit route allowlist, and anything not on it raises before the request leaves the
process:

| method | path | why |
|---|---|---|
| GET | `/services/data/vXX.0/query` | SOQL |
| GET | `/services/data/vXX.0/query/{locator}` | pagination |
| GET | `/services/data/vXX.0/sobjects/{name}/describe` | field catalog |
| GET | `/services/data/vXX.0/limits` | API budget checks |
| POST | `/services/data/vXX.0/jobs/query` | **Bulk 2.0 query job creation — a read** |
| GET | `/services/data/vXX.0/jobs/query/{id}` | job status poll |
| GET | `/services/data/vXX.0/jobs/query/{id}/results` | result chunks |

Everything else — `/sobjects/{name}` POST/PATCH/DELETE, `/composite`, `/jobs/ingest`
(the *write* Bulk endpoint, one word away from the allowed one), `/tooling/sobjects`,
Metadata API, `/actions` — raises `WriteAttemptError`. Deny by default; a new route is a
deliberate edit to a table a reviewer can read in ten seconds.

**No `DELETE` verb appears anywhere in the codebase.** Bulk query jobs are left to
expire on their own (7 days) rather than being cleaned up, purely so that
`grep -rn "DELETE\|delete(" src/` returning nothing is a property anyone can verify in
one command. Skipping the tidy-up is worth the auditability.

### Layers of defense, outermost first

1. **Transport allowlist** (above) — mechanism. Cannot be bypassed by higher layers.
2. **`soql_query` parser guard** — `sqlglot`, exactly one statement, must be `SELECT`,
   no DML/DDL keywords, no `FOR UPDATE` (it takes row locks even though it isn't DML).
3. **`@requires_write` + `--allow-write`** — policy, retained from the bootstrap prompt.
   Note it is **inert in P1**: the transport has no write routes, so the flag grants
   nothing. It exists to prove the pattern before there is anything to guard.
4. **Subprocess allowlist** — the only shell command is
   `sf org display --json --target-org <alias>`, built from a fixed argv with the alias
   passed as a list element, never string-interpolated. `sf data`, `sf project deploy`,
   `sf apex run`, and `sf org delete` are never invoked. Subprocess output is never
   logged, because `sf org display --json` prints a live access token.

### Verified in CI

- A test asserting every non-allowlisted (method, path) raises `WriteAttemptError`,
  including the `jobs/ingest` vs `jobs/query` near-miss.
- A grep test failing the build on `DELETE`, `PATCH`, `jobs/ingest`, or
  `deploy` in `src/`.
- Fuzz the `soql_query` guard with DML payloads and stacked statements.

### Session note

Everything run against `appfoliosteph` so far has been read-only: `sf org list` and
`sf data query` with `SELECT`/aggregate SOQL only. No DML, no metadata change, no job
creation. The org's only interaction with this project to date is having been read.

---

## 6. Decisions I need from you

**Resolved since the first draft:** test org is `appfoliosteph` (validated read-only);
no personal identifiers are persisted (§2.7); read-only is enforced at the transport
layer (§5); Bulk 2.0 is in P1 scope (§2.6); SetupEntityAccess is scope-filtered (§2.3);
`is_internal_domain` dropped — the ingest never reads the email field.

Still open:

1. **Single DB file vs. per-org file.** I've specified single (cross-org comparison is a
   real question; DuckDB single-writer is fine for one server process). Per-org is
   cleaner for client data isolation, which may matter more for consulting use —
   and §2.7 lowers the stakes either way, since the file now holds no identifiers.
   *My call: single, with `ORGINTEL_DB` override so a client engagement can be
   sandboxed to its own file.*

2. **Muting permission sets in the P1 schema.** The AppFolio org has **zero**, so this
   is still unvalidated against reality. It costs nothing to carry and prevents a
   silent-wrong-answer class of bug in P2 (union semantics applied to a *subtractive*
   permission set). I'd keep it. Flagging that it's an untested code path.

3. **No PK on `field_perms`.** Now strongly justified: 857k rows, and DuckDB's PK is an
   ART index built row-at-a-time on insert. It also composes badly with the bulk
   CSV-into-DuckDB path in §2.6, which wants an unencumbered append.

4. **`system_perms` tall instead of ~180 wide columns.** Costs a slightly awkward
   unpivot on ingest; buys immunity to Salesforce's thrice-yearly release cadence.

5. **Python version.** `uv` install command is in the handoff. Pin 3.12 to match the
   spec, or target the 3.13.2 already installed? Nothing in the stack blocks 3.13, and
   3.12 costs one extra managed download. **This is the only thing blocking
   implementation.**
