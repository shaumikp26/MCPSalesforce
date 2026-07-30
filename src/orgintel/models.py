"""Pydantic response models for the six P1 tools. See DESIGN-P1.md §3.

The central constraint (the model never sees raw Salesforce output) is enforced
structurally, not by discipline: every response carries a ``Budget``, and a validator
rejects a truncated response that fails to tell the caller how to narrow. A truncation
the agent can't act on is what makes it loop.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Budget(_Frozen):
    """Present on every tool response. Truncation is always disclosed and actionable."""

    truncated: bool = False
    shown: int
    total: int
    est_tokens: int
    narrow_with: str | None = None  # concrete next call, not an apology

    @model_validator(mode="after")
    def _truncation_is_actionable(self) -> Budget:
        if self.truncated and not self.narrow_with:
            raise ValueError("truncated=True requires narrow_with (how to narrow the query)")
        if self.shown > self.total:
            raise ValueError("shown cannot exceed total")
        return self


class ToolResponse(_Frozen):
    budget: Budget
    warnings: list[str] = []  # partial snapshots, Outdated PSGs, stale cache, redactions


# --------------------------------------------------------------------------- #
# snapshot_org
# --------------------------------------------------------------------------- #
class TableStat(_Frozen):
    table: str
    rows: int
    api_calls: int
    elapsed_ms: int
    error: str | None = None


class SnapshotSummary(ToolResponse):
    """Statistics only. No permission rows ever cross this boundary."""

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
    next_steps: list[str]


# --------------------------------------------------------------------------- #
# list_snapshots
# --------------------------------------------------------------------------- #
class SnapshotInfo(_Frozen):
    snapshot_id: str
    org_id: str
    org_alias: str | None
    taken_at: datetime
    status: Literal["complete", "partial", "failed"]
    total_rows: int
    principal_count: int
    user_count: int


class SnapshotList(ToolResponse):
    snapshots: list[SnapshotInfo]  # newest first


# --------------------------------------------------------------------------- #
# list_profiles
# --------------------------------------------------------------------------- #
class ProfileSummary(_Frozen):
    profile_id: str  # Profile.Id, not the shadow permset id
    name: str
    license_name: str | None
    user_count: int
    active_user_count: int
    object_perm_count: int
    field_perm_count: int
    system_perm_count: int
    has_modify_all_data: bool


class ProfileSummaryTable(ToolResponse):
    snapshot_id: str
    profiles: list[ProfileSummary]  # sorted by user_count desc
    total_profiles: int
    unassigned_profiles: int  # zero users — the consolidation shortlist


# --------------------------------------------------------------------------- #
# describe_object
# --------------------------------------------------------------------------- #
class FieldInfo(_Frozen):
    api_name: str
    label: str | None
    data_type: str
    is_custom: bool
    is_encrypted: bool
    is_permissionable: bool
    sensitivity_guess: bool
    matched_patterns: list[str] = []  # which YAML rules fired — auditable, not a black box


class ObjectDescription(ToolResponse):
    api_name: str
    label: str | None
    is_custom: bool
    field_count: int
    sensitive_field_count: int
    fields: list[FieldInfo]  # sensitive fields ordered first when truncated


# --------------------------------------------------------------------------- #
# permission_diff
# --------------------------------------------------------------------------- #
class PrincipalRef(_Frozen):
    id: str
    kind: Literal["profile", "permission_set", "permission_set_group"]
    name: str
    label: str | None


class FieldDiffGroup(_Frozen):
    """Differing fields grouped by their (a_perm, b_perm) signature (DESIGN §3.6).
    '47 fields where A has RE and B has nothing' is one row, not 47 — and it is the
    exact shape a permission set should become."""

    a_perm: str  # "RE" | "R" | "-"
    b_perm: str
    field_count: int
    sample_fields: list[str]  # capped at 10
    all_permissionable: bool  # true => "every permissionable field on this object"


class ObjectDiff(_Frozen):
    sobject_type: str
    a_object_perm: str  # "CRED"-style, "-" for none
    b_object_perm: str
    object_perm_differs: bool
    field_groups: list[FieldDiffGroup]
    fields_identical: int


class SetupEntityDiff(_Frozen):
    setup_entity_type: str
    setup_entity_name: str | None
    setup_entity_id: str


class DiffSummary(_Frozen):
    objects_only_a: int
    objects_only_b: int
    objects_differing: int
    identical_objects: int


class PermissionDiff(ToolResponse):
    snapshot_id: str
    a: PrincipalRef
    b: PrincipalRef
    summary: DiffSummary
    object_diffs: list[ObjectDiff]  # sorted by magnitude of difference
    system_perms_only_a: list[str]
    system_perms_only_b: list[str]
    setup_access_only_a: list[SetupEntityDiff]
    setup_access_only_b: list[SetupEntityDiff]
    legend: dict[str, str]


# --------------------------------------------------------------------------- #
# soql_query
# --------------------------------------------------------------------------- #
class QueryResult(ToolResponse):
    query: str  # as executed after normalization
    columns: list[str]
    rows: list[list[str | None]]  # positional; column names not repeated per row
    row_count: int
    total_size: int  # SF's totalSize — how much was NOT returned
    truncated_columns: list[str]  # text columns clipped
    redacted_columns: list[str]  # identifier columns masked per §2.7


# --------------------------------------------------------------------------- #
# find_sensitive_access (P2)
# --------------------------------------------------------------------------- #
class SensitiveFieldOut(_Frozen):
    sobject: str
    field: str
    matched_patterns: list[str]
    principals_granting: int
    users_with_read: int
    users_with_edit: int


class SensitivePrincipalOut(_Frozen):
    principal_id: str
    name: str
    kind: str
    sensitive_field_count: int
    sample_fields: list[str]


class SensitiveAccessReport(ToolResponse):
    snapshot_id: str
    total_sensitive_fields: int
    total_principals_granting: int
    total_users_with_access: int
    sensitive_fields: list[SensitiveFieldOut]     # by affected users desc
    principals: list[SensitivePrincipalOut]        # by sensitive field count desc


# --------------------------------------------------------------------------- #
# verify_decomposition (P2) — input + output
# --------------------------------------------------------------------------- #
class ProposedPermissionSetIn(_Frozen):
    key: str
    object_grants: dict[str, int] = {}          # "Account" -> mask
    field_grants: dict[str, int] = {}           # "Account.SSN__c" -> mask
    system_grants: list[str] = []
    compose_from: list[str] = []                 # existing principal_ids or other keys
    is_muting: bool = False


class ProposedGroupIn(_Frozen):
    key: str
    component_keys: list[str]


class ProposedAssignmentIn(_Frozen):
    user_id: str
    base_key: str | None = None
    permission_set_keys: list[str] = []
    group_keys: list[str] = []


class ProposalIn(_Frozen):
    permission_sets: list[ProposedPermissionSetIn] = []
    groups: list[ProposedGroupIn] = []
    assignments: list[ProposedAssignmentIn] = []


class UserDeltaOut(_Frozen):
    user_id: str
    added: list[str]
    removed: list[str]


class VerifyReport(ToolResponse):
    snapshot_id: str
    verified: bool
    users_checked: int
    users_unchanged: int
    users_with_changes: int
    users_not_covered: int
    changes: list[UserDeltaOut]        # worst first, bounded
    not_covered_sample: list[str]


# --------------------------------------------------------------------------- #
# propose_decomposition (P4)
# --------------------------------------------------------------------------- #
class BaseProposalOut(_Frozen):
    key: str                           # placeholder — the model supplies the real name
    member_profile_ids: list[str]
    member_names: list[str]            # current profile names; the model's vocabulary
    user_count: int
    object_grant_sample: list[str]     # "Account:CRED" style
    shared_grant_count: int
    within_cluster_differences: int    # grants that vary across members (become deviations)


class DeviationProposalOut(_Frozen):
    key: str
    profile_id: str
    profile_name: str
    grant_count: int
    object_grant_sample: list[str]


class ProposeReport(ToolResponse):
    """The VERIFIED structure plus the raw material a model needs to name it. Names and
    rationale are deliberately absent — that's the model's job, not the tool's."""

    snapshot_id: str
    verified: bool
    base_count: int
    target_base_count: int | None
    bases: list[BaseProposalOut]
    deviations: list[DeviationProposalOut]
    # present only when verification FAILED — the proposal is withheld, the reason is not
    verify_failure: VerifyReport | None = None
