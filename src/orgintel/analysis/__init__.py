"""Pure functions only. No network, no DB, no model. Fully unit-testable."""

from .budget import DEFAULT_TOKEN_BUDGET, est_tokens, fits
from .cluster import ClusterResult, ProfileCluster, cluster_profiles
from .diff import DiffResult, PrincipalPerms, diff_principals
from .effective import (
    SourceSets,
    combine_sources,
    effective_permissions,
    resolve_user_sources,
)
from .permissions import (
    OBJ_LEGEND,
    field_mask,
    format_field_mask,
    format_obj_mask,
    object_mask,
)
from .propose import (
    BaseProposal,
    DeviationProposal,
    ProposalResult,
    propose_decomposition,
)
from .redact import redact_rows
from .sensitive import (
    SensitiveAccessResult,
    SensitiveField,
    SensitivePrincipal,
    find_sensitive_access,
)
from .snapshot_model import (
    Assignment,
    EffectivePermissions,
    Principal,
    SnapshotData,
    UserRow,
)
from .soql_guard import SoqlRejected, guard_soql
from .verify import (
    Proposal,
    ProposalError,
    ProposedAssignment,
    ProposedGroup,
    ProposedPermissionSet,
    UserDelta,
    VerifyResult,
    verify_decomposition,
)

__all__ = [
    "DEFAULT_TOKEN_BUDGET",
    "OBJ_LEGEND",
    "Assignment",
    "BaseProposal",
    "ClusterResult",
    "DeviationProposal",
    "DiffResult",
    "EffectivePermissions",
    "Principal",
    "PrincipalPerms",
    "ProfileCluster",
    "Proposal",
    "ProposalError",
    "ProposalResult",
    "ProposedAssignment",
    "ProposedGroup",
    "ProposedPermissionSet",
    "SensitiveAccessResult",
    "SensitiveField",
    "SensitivePrincipal",
    "SnapshotData",
    "SoqlRejected",
    "SourceSets",
    "UserDelta",
    "UserRow",
    "VerifyResult",
    "cluster_profiles",
    "combine_sources",
    "diff_principals",
    "effective_permissions",
    "est_tokens",
    "field_mask",
    "find_sensitive_access",
    "fits",
    "format_field_mask",
    "format_obj_mask",
    "guard_soql",
    "object_mask",
    "propose_decomposition",
    "redact_rows",
    "resolve_user_sources",
    "verify_decomposition",
]
