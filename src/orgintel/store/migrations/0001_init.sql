-- orgintel P1 snapshot schema. See DESIGN-P1.md §2.
--
-- Design invariants encoded here:
--   * ONE principals table, not three. In Salesforce a Profile IS a PermissionSet
--     (the shadow permset, IsOwnedByProfile=true). ObjectPermissions/FieldPermissions
--     .ParentId always points at a permset, never a profile. Discriminate by `kind`.
--   * snapshot_id (a ULID) is the first column of every primary key, so multiple
--     snapshots of the same org coexist and diff over time.
--   * NO personal identifiers. users has no name/username/email columns (DESIGN §2.7).
--   * NO primary key on field_perms — it is the 850k-row table and DuckDB's PK is an
--     ART index built row-at-a-time on insert (DESIGN §2.3).
--   * system_perms is TALL, not ~180 wide boolean columns, so a Salesforce release
--     that adds a permission needs no migration (DESIGN §2.3).

-- ---------------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------------
CREATE TYPE snapshot_status AS ENUM ('running', 'complete', 'partial', 'failed');

CREATE TYPE principal_kind AS ENUM (
    'profile',              -- the shadow permset; carries profile_id
    'permission_set',       -- PermissionSet.Type in (Regular, Standard, Session)
    'psg_aggregate',        -- PermissionSet.Type = 'Group' (the computed rollup)
    'muting',               -- PermissionSet.Type = 'Muting' (SUBTRACTS from a PSG)
    'permission_set_group'  -- PermissionSetGroup itself (users assign to this)
);

-- ---------------------------------------------------------------------------
-- Provenance
-- ---------------------------------------------------------------------------
CREATE TABLE snapshots (
    snapshot_id  VARCHAR PRIMARY KEY,
    org_id       VARCHAR NOT NULL,            -- 18-char, normalized on ingest
    org_alias    VARCHAR,                     -- SFDX alias; informational, not stable
    instance_url VARCHAR NOT NULL,
    is_sandbox   BOOLEAN,
    api_version  VARCHAR NOT NULL,
    scope        VARCHAR[] NOT NULL,          -- tables requested
    status       snapshot_status NOT NULL,
    taken_at     TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    tool_version VARCHAR NOT NULL             -- orgintel version that wrote it
);

-- Per-table provenance. This table IS the payload of snapshot_org's response.
-- A non-null `error` marks a partial table: analysis over it must warn loudly,
-- because "no SSN access found" computed over a truncated table is a lie.
CREATE TABLE snapshot_tables (
    snapshot_id VARCHAR NOT NULL,
    table_name  VARCHAR NOT NULL,
    row_count   BIGINT  NOT NULL,
    api_calls   INTEGER NOT NULL,             -- pagination round trips; feeds cost story
    elapsed_ms  INTEGER NOT NULL,
    error       VARCHAR,
    PRIMARY KEY (snapshot_id, table_name)
);

-- ---------------------------------------------------------------------------
-- Principals
-- ---------------------------------------------------------------------------
CREATE TABLE principals (
    snapshot_id      VARCHAR NOT NULL,
    principal_id     VARCHAR NOT NULL,        -- PermissionSet.Id, or PSG.Id for the group row
    kind             principal_kind NOT NULL,
    api_name         VARCHAR NOT NULL,        -- PermissionSet.Name / PSG.DeveloperName
    label            VARCHAR,
    description      VARCHAR,
    namespace_prefix VARCHAR,                 -- non-null => managed package
    is_custom        BOOLEAN,
    profile_id       VARCHAR,                 -- kind='profile' only: the Profile.Id (public identity)
    license_id       VARCHAR,
    license_name     VARCHAR,                 -- denormalized; avoids a join on every tool
    user_type        VARCHAR,
    psg_status       VARCHAR,                 -- kind in (psg_aggregate, permission_set_group)
    PRIMARY KEY (snapshot_id, principal_id)
);

-- A PSG produces two principal rows (the group + its aggregate permset), linked here.
CREATE TABLE psg_components (
    snapshot_id       VARCHAR NOT NULL,
    group_id          VARCHAR NOT NULL,       -- PermissionSetGroup.Id
    permission_set_id VARCHAR NOT NULL,       -- component (may be kind='muting')
    PRIMARY KEY (snapshot_id, group_id, permission_set_id)
);

-- ---------------------------------------------------------------------------
-- Permission facts
-- ---------------------------------------------------------------------------
CREATE TABLE object_perms (
    snapshot_id  VARCHAR NOT NULL,
    parent_id    VARCHAR NOT NULL,            -- -> principals.principal_id (a permset)
    sobject_type VARCHAR NOT NULL,
    p_create     BOOLEAN NOT NULL,
    p_read       BOOLEAN NOT NULL,
    p_edit       BOOLEAN NOT NULL,
    p_delete     BOOLEAN NOT NULL,
    p_view_all   BOOLEAN NOT NULL,
    p_modify_all BOOLEAN NOT NULL,
    perm_mask    UTINYINT NOT NULL,           -- C=1 R=2 E=4 D=8 VA=16 MA=32
    PRIMARY KEY (snapshot_id, parent_id, sobject_type)
);

-- No PRIMARY KEY (DESIGN §2.3). Salesforce guarantees uniqueness; snapshots are
-- append-only. Two indexes cover both access patterns (by principal / by field).
-- Absence of a row means NO ACCESS; SF only creates rows for permissionable fields.
CREATE TABLE field_perms (
    snapshot_id  VARCHAR NOT NULL,
    parent_id    VARCHAR NOT NULL,
    sobject_type VARCHAR NOT NULL,            -- split from SF's "Account.SSN__c" on ingest
    field_name   VARCHAR NOT NULL,            -- bare field name
    p_read       BOOLEAN NOT NULL,
    p_edit       BOOLEAN NOT NULL,
    perm_mask    UTINYINT NOT NULL            -- R=1 E=2
);
CREATE INDEX ix_field_perms_parent ON field_perms (snapshot_id, parent_id, sobject_type);
CREATE INDEX ix_field_perms_field  ON field_perms (snapshot_id, sobject_type, field_name);

-- Tall. Only granted=true rows stored. perm_name has the 'Permissions' prefix stripped.
CREATE TABLE system_perms (
    snapshot_id VARCHAR NOT NULL,
    parent_id   VARCHAR NOT NULL,
    perm_name   VARCHAR NOT NULL,             -- 'ModifyAllData'
    granted     BOOLEAN NOT NULL,
    PRIMARY KEY (snapshot_id, parent_id, perm_name)
);

CREATE TABLE setup_entity_access (
    snapshot_id       VARCHAR NOT NULL,
    parent_id         VARCHAR NOT NULL,
    setup_entity_id   VARCHAR NOT NULL,
    setup_entity_type VARCHAR NOT NULL,       -- CustomPermission, ConnectedApplication, TabSet...
    setup_entity_name VARCHAR,
    PRIMARY KEY (snapshot_id, parent_id, setup_entity_id)
);

-- ---------------------------------------------------------------------------
-- Users and assignments  (NO personal identifiers — DESIGN §2.7)
-- ---------------------------------------------------------------------------
CREATE TABLE users (
    snapshot_id        VARCHAR NOT NULL,
    user_id            VARCHAR NOT NULL,      -- opaque org-scoped pointer; required for joins
    profile_id         VARCHAR NOT NULL,
    user_type          VARCHAR,
    is_active          BOOLEAN NOT NULL,
    last_login_date    TIMESTAMPTZ,           -- null = never logged in; feeds P2 over-privilege
    created_date       TIMESTAMPTZ,
    is_service_account BOOLEAN NOT NULL,      -- derived from username, which is then discarded
    PRIMARY KEY (snapshot_id, user_id)
);

-- A PSG assignment writes ONE row with BOTH group_id and permission_set_id set.
-- Direct-assignment counts must filter group_id IS NULL (DESIGN §2.4).
CREATE TABLE assignments (
    snapshot_id       VARCHAR NOT NULL,
    assignment_id     VARCHAR NOT NULL,
    assignee_id       VARCHAR NOT NULL,
    permission_set_id VARCHAR NOT NULL,       -- always populated (aggregate permset for a PSG)
    group_id          VARCHAR,                -- non-null => a PSG assignment
    expiration_date   TIMESTAMPTZ,
    PRIMARY KEY (snapshot_id, assignment_id)
);

-- ---------------------------------------------------------------------------
-- Field catalog (describe cache) — keyed by org_id, NOT snapshot_id.
-- Schema changes on a different cadence than permissions. fetched_at drives a TTL.
-- is_permissionable resolves the "no row means no access" ambiguity in diffing.
-- ---------------------------------------------------------------------------
CREATE TABLE field_catalog (
    org_id            VARCHAR NOT NULL,
    sobject_type      VARCHAR NOT NULL,
    field_name        VARCHAR NOT NULL,
    label             VARCHAR,
    data_type         VARCHAR,
    length            INTEGER,
    is_custom         BOOLEAN,
    is_encrypted      BOOLEAN,
    is_permissionable BOOLEAN,
    is_nillable       BOOLEAN,
    fetched_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, sobject_type, field_name)
);
