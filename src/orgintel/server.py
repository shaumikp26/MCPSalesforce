"""FastMCP tool definitions. Thin: validate input, delegate to analysis/store/snapshot,
shape output for a model. No business logic beyond that (DESIGN §2 layering).

Every response fits ~2k tokens by construction. The write-guard scaffolding
(--allow-write, @requires_write) exists but is INERT in P1: there are no write tools and
the transport has no write routes, so the flag grants nothing. It proves the pattern
before there is anything dangerous to guard (DESIGN §5).
"""

from __future__ import annotations

import argparse
import functools
import json
import os
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from . import __version__
from .analysis import (
    OBJ_LEGEND,
    SoqlRejected,
    diff_principals,
    est_tokens,
    guard_soql,
    redact_rows,
)
from .analysis import find_sensitive_access as _find_sensitive_access
from .analysis import propose_decomposition as _propose_decomposition
from .analysis import verify_decomposition as _verify_decomposition
from .analysis.diff import DiffResult
from .analysis.verify import (
    Proposal,
    ProposalError,
    ProposedAssignment,
    ProposedGroup,
    ProposedPermissionSet,
)
from .clients.auth import AuthError, sfdx_org_auth
from .clients.rest import RestClient
from .clients.transport import AsyncClient
from .config import load_config
from .models import (
    BaseProposalOut,
    Budget,
    DeviationProposalOut,
    DiffSummary,
    FieldDiffGroup,
    FieldInfo,
    ObjectDescription,
    ObjectDiff,
    PermissionDiff,
    PrincipalRef,
    ProfileSummary,
    ProfileSummaryTable,
    ProposalIn,
    ProposeReport,
    QueryResult,
    SensitiveAccessReport,
    SensitiveFieldOut,
    SensitivePrincipalOut,
    SetupEntityDiff,
    SnapshotInfo,
    SnapshotList,
    SnapshotSummary,
    TableStat,
    UserDeltaOut,
    VerifyReport,
)
from .snapshot import run_snapshot
from .store import queries, readonly, writable

mcp = FastMCP("orgintel")

ALLOW_WRITE = False  # flipped by --allow-write; no P1 tool consults it yet.


def requires_write[F: Callable[..., Awaitable[Any]]](fn: F) -> F:
    """Guard for future write tools. Inert in P1 (no tool wears it)."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not ALLOW_WRITE:
            raise PermissionError(
                f"{fn.__name__} needs a writable server. Relaunch with --allow-write. "
                f"orgintel defaults to read-only."
            )
        return await fn(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def _budget(shown: int, total: int, payload: str, narrow_with: str | None) -> Budget:
    return Budget(
        truncated=shown < total,
        shown=shown,
        total=total,
        est_tokens=est_tokens(payload),
        narrow_with=narrow_with if shown < total else None,
    )


# --------------------------------------------------------------------------- #
# Tier 1 — acquisition
# --------------------------------------------------------------------------- #
@mcp.tool()
async def snapshot_org(org_alias: str, scope: list[str] | None = None) -> dict[str, Any]:
    """Bulk-fetch a Salesforce org's permission architecture into the local snapshot
    store. Returns ONLY summary statistics — never permission rows. scope defaults to
    all tables; pass 'setup_entity_access:apex' to include Apex (off by default)."""
    try:
        auth = await sfdx_org_auth(org_alias)
    except AuthError as exc:
        return {"error": str(exc)}

    with writable() as conn:
        result = await run_snapshot(auth, conn, org_alias=org_alias, scope=scope)

    tables = [TableStat(table=t["table_name"], rows=t["row_count"], api_calls=t["api_calls"],
                        elapsed_ms=t["elapsed_ms"], error=t["error"]) for t in result["tables"]]
    warnings = [f"table {t.table} partial: {t.error}" for t in tables if t.error]
    summary = SnapshotSummary(
        budget=Budget(shown=len(tables), total=len(tables), est_tokens=400),
        warnings=warnings,
        snapshot_id=result["snapshot_id"], org_id=result["org_id"],
        org_alias=result["org_alias"], instance_url=result["instance_url"],
        is_sandbox=result["is_sandbox"], api_version=result["api_version"],
        status=result["status"], taken_at=result["taken_at"],
        elapsed_ms=result["elapsed_ms"], tables=tables,
        next_steps=[
            f"list_profiles(snapshot_id='{result['snapshot_id']}')",
            f"permission_diff(snapshot_id='{result['snapshot_id']}', a=..., b=...)",
        ],
    )
    return summary.model_dump(mode="json")


@mcp.tool()
async def list_snapshots() -> dict[str, Any]:
    """List available snapshots (newest first) with org, timestamp, and row counts."""
    with readonly() as conn:
        rows = queries.list_snapshots(conn)
    infos = [SnapshotInfo(**r) for r in rows]
    payload = json.dumps([i.model_dump(mode="json") for i in infos], default=str)
    return SnapshotList(
        budget=_budget(len(infos), len(infos), payload, None), snapshots=infos
    ).model_dump(mode="json")


@mcp.tool()
async def describe_object(org_alias: str, api_name: str) -> dict[str, Any]:
    """Live describe of an object's fields with a sensitivity_guess flag per field
    (SSN/DOB/account-number/etc from config). Sensitive fields ordered first."""
    cfg = load_config()
    try:
        auth = await sfdx_org_auth(org_alias)
    except AuthError as exc:
        return {"error": str(exc)}
    async with AsyncClient(auth.instance_url, auth.access_token) as client:
        desc = await RestClient(client, auth.api_version).describe(api_name)

    fields: list[FieldInfo] = []
    for f in desc.get("fields", []):
        encrypted = bool(f.get("encrypted"))
        matched = cfg.match_field(str(f.get("name")), f.get("label"), is_encrypted=encrypted)
        fields.append(FieldInfo(
            api_name=str(f.get("name")), label=f.get("label"),
            data_type=str(f.get("type")), is_custom=bool(f.get("custom")),
            is_encrypted=encrypted, is_permissionable=bool(f.get("permissionable")),
            sensitivity_guess=bool(matched), matched_patterns=matched,
        ))
    fields.sort(key=lambda fi: (not fi.sensitivity_guess, fi.api_name))
    sensitive = sum(1 for fi in fields if fi.sensitivity_guess)

    # Sensitive-first ordering means a tight cap still surfaces every flagged field
    # (a real object here has ~260 fields; showing all blows the ~2k-token target).
    cap = max(50, sensitive)
    shown = fields[:cap]
    payload = json.dumps([f.model_dump() for f in shown], default=str)
    return ObjectDescription(
        budget=_budget(len(shown), len(fields), payload,
                       "narrow by requesting a specific object with fewer fields"),
        api_name=str(desc.get("name", api_name)), label=desc.get("label"),
        is_custom=bool(desc.get("custom")), field_count=len(fields),
        sensitive_field_count=sensitive, fields=shown,
    ).model_dump(mode="json")


@mcp.tool()
async def soql_query(org_alias: str, query: str, max_rows: int = 200) -> dict[str, Any]:
    """Read-only SOQL. SELECT-only (parser-guarded), hard row cap, identifier columns
    (Name/Email/Phone/...) redacted before results are returned (DESIGN §2.7)."""
    try:
        normalized, cap = guard_soql(query, max_rows=max_rows)
    except SoqlRejected as exc:
        return {"error": str(exc)}
    try:
        auth = await sfdx_org_auth(org_alias)
    except AuthError as exc:
        return {"error": str(exc)}

    async with AsyncClient(auth.instance_url, auth.access_token) as client:
        page = await RestClient(client, auth.api_version).query_page(normalized, max_rows=cap)

    records = page.get("records", [])
    columns: list[str] = []
    for rec in records:
        for k in rec:
            if k != "attributes" and k not in columns:
                columns.append(k)
    rows: list[list[str | None]] = []
    truncated_cols: set[str] = set()
    for rec in records:
        row: list[str | None] = []
        for col in columns:
            val = rec.get(col)
            if isinstance(val, str) and len(val) > 200:
                val = val[:200]
                truncated_cols.add(col)
            row.append(None if val is None else str(val))
        rows.append(row)

    masked, redacted = redact_rows(columns, rows)
    payload = json.dumps({"columns": columns, "rows": masked}, default=str)
    warnings = [f"redacted identifier columns: {', '.join(redacted)}"] if redacted else []
    total = int(page.get("totalSize", len(masked)))
    return QueryResult(
        budget=_budget(len(masked), max(total, len(masked)), payload,
                       "add a WHERE clause or lower max_rows"),
        warnings=warnings, query=normalized, columns=columns, rows=masked,
        row_count=len(masked), total_size=total,
        truncated_columns=sorted(truncated_cols), redacted_columns=redacted,
    ).model_dump(mode="json")


# --------------------------------------------------------------------------- #
# Tier 2 — analysis
# --------------------------------------------------------------------------- #
@mcp.tool()
async def list_profiles(snapshot_id: str, include_user_counts: bool = True) -> dict[str, Any]:
    """Profiles in a snapshot: name, license, user count, perm cardinality, and whether
    they hold ModifyAllData. Sorted by user count desc. Unassigned profiles surfaced."""
    _ = include_user_counts  # counts are cheap; always computed
    with readonly() as conn:
        if not queries.snapshot_exists(conn, snapshot_id):
            return {"error": f"no snapshot {snapshot_id!r}. Run list_snapshots to see valid ids."}
        data = queries.list_profiles(conn, snapshot_id)

    profiles = [ProfileSummary(**p) for p in data["profiles"]]
    cap = 60
    shown = profiles[:cap]
    payload = json.dumps([p.model_dump() for p in shown], default=str)
    return ProfileSummaryTable(
        budget=_budget(len(shown), len(profiles), payload,
                       "no direct filter yet; profiles beyond 60 are lower-user-count"),
        snapshot_id=snapshot_id, profiles=shown,
        total_profiles=data["total_profiles"], unassigned_profiles=data["unassigned_profiles"],
    ).model_dump(mode="json")


@mcp.tool()
async def permission_diff(snapshot_id: str, principal_a: str, principal_b: str) -> dict[str, Any]:
    """Symmetric difference of permissions between two principals (profile or permission
    set). Differing fields grouped by (a_perm, b_perm) signature. The P1 workhorse.

    PSGs are out of scope in P1 (they need union-minus-muting resolution — P2's
    effective_permissions); passing one returns an instructive error, not a wrong answer.
    """
    with readonly() as conn:
        if not queries.snapshot_exists(conn, snapshot_id):
            return {"error": f"no snapshot {snapshot_id!r}. Run list_snapshots to see valid ids."}
        ra = queries.resolve_principal(conn, snapshot_id, principal_a)
        rb = queries.resolve_principal(conn, snapshot_id, principal_b)
        if ra is None or rb is None:
            missing = principal_a if ra is None else principal_b
            return {"error": f"principal {missing!r} not found in snapshot. "
                             f"Use list_profiles or soql_query on PermissionSet to find ids."}
        for r in (ra, rb):
            if r["kind"] in ("psg_aggregate", "permission_set_group", "muting"):
                return {"error": f"principal {r['name']!r} is a {r['kind']}; PSG/muting "
                                 f"resolution is not in P1. Diff a profile or permission set."}
        org_row = conn.execute(
            "SELECT org_id FROM snapshots WHERE snapshot_id = ?", [snapshot_id]
        ).fetchone()
        org_id = org_row[0] if org_row else ""
        pa = queries.load_principal_perms(conn, snapshot_id, ra["principal_id"])
        pb = queries.load_principal_perms(conn, snapshot_id, rb["principal_id"])
        pcounts = queries.permissionable_counts(conn, str(org_id))
        warnings = [f"snapshot has partial tables: {', '.join(pt)}"
                    for pt in [queries.partial_tables(conn, snapshot_id)] if pt]

    result = diff_principals(pa, pb, permissionable_counts=pcounts)
    return _shape_diff(snapshot_id, ra, rb, result, warnings).model_dump(mode="json")


def _pref(r: dict[str, Any]) -> PrincipalRef:
    kind: Literal["profile", "permission_set", "permission_set_group"]
    if r["kind"] == "profile":
        kind = "profile"
    elif r["kind"] in ("psg_aggregate", "permission_set_group"):
        kind = "permission_set_group"
    else:
        kind = "permission_set"
    pid = r["profile_id"] if r["kind"] == "profile" and r["profile_id"] else r["principal_id"]
    return PrincipalRef(id=pid, kind=kind, name=r["name"], label=r["label"])


def _shape_diff(
    snapshot_id: str, ra: dict[str, Any], rb: dict[str, Any],
    result: DiffResult, warnings: list[str],
) -> PermissionDiff:
    cap = 40
    obj_diffs = [
        ObjectDiff(
            sobject_type=od.sobject_type, a_object_perm=od.a_object_perm,
            b_object_perm=od.b_object_perm, object_perm_differs=od.object_perm_differs,
            fields_identical=od.fields_identical,
            field_groups=[
                FieldDiffGroup(
                    a_perm=g.a_perm, b_perm=g.b_perm, field_count=g.field_count,
                    sample_fields=g.sample_fields, all_permissionable=g.all_permissionable,
                )
                for g in od.field_groups
            ],
        )
        for od in result.object_diffs[:cap]
    ]
    payload = json.dumps([o.model_dump() for o in obj_diffs], default=str)
    total_objs = len(result.object_diffs)
    return PermissionDiff(
        budget=_budget(len(obj_diffs), total_objs, payload,
                       "objects are sorted by divergence; the top 40 are the biggest"),
        warnings=warnings, snapshot_id=snapshot_id, a=_pref(ra), b=_pref(rb),
        summary=DiffSummary(
            objects_only_a=result.objects_only_a, objects_only_b=result.objects_only_b,
            objects_differing=result.objects_differing, identical_objects=result.identical_objects,
        ),
        object_diffs=obj_diffs,
        system_perms_only_a=result.system_only_a, system_perms_only_b=result.system_only_b,
        setup_access_only_a=[
            SetupEntityDiff(setup_entity_type=t, setup_entity_name=n, setup_entity_id=i)
            for t, n, i in result.setup_only_a
        ],
        setup_access_only_b=[
            SetupEntityDiff(setup_entity_type=t, setup_entity_name=n, setup_entity_id=i)
            for t, n, i in result.setup_only_b
        ],
        legend=OBJ_LEGEND,
    )


@mcp.tool()
async def find_sensitive_access(snapshot_id: str) -> dict[str, Any]:
    """Every principal granting read/edit on a field whose name matches a sensitivity
    pattern (SSN/DOB/account-number/card/comp/… from config), with how many users end up
    with that access (resolved through effective permissions, honoring muting). Recall is
    prioritized over precision — expect broad matches."""
    with readonly() as conn:
        if not queries.snapshot_exists(conn, snapshot_id):
            return {"error": f"no snapshot {snapshot_id!r}. Run list_snapshots to see valid ids."}
        snap = queries.load_snapshot_data(conn, snapshot_id)

    report = _find_sensitive_access(snap, load_config())

    fcap, pcap = 30, 15
    fields = [
        SensitiveFieldOut(
            sobject=f.sobject, field=f.field, matched_patterns=f.matched_patterns,
            principals_granting=f.principals_granting,
            users_with_read=f.users_with_read, users_with_edit=f.users_with_edit,
        )
        for f in report.sensitive_fields[:fcap]
    ]
    principals = [
        SensitivePrincipalOut(
            principal_id=p.principal_id, name=p.name, kind=p.kind,
            sensitive_field_count=p.sensitive_field_count, sample_fields=p.sample_fields[:5],
        )
        for p in report.principals[:pcap]
    ]
    payload = json.dumps(
        {"f": [x.model_dump() for x in fields], "p": [x.model_dump() for x in principals]},
        default=str,
    )
    shown = len(fields) + len(principals)
    total = report.total_sensitive_fields + report.total_principals_granting
    return SensitiveAccessReport(
        budget=_budget(shown, total, payload,
                       "fields sorted by affected users; the top 40 are the highest-exposure"),
        warnings=report.warnings,
        snapshot_id=snapshot_id,
        total_sensitive_fields=report.total_sensitive_fields,
        total_principals_granting=report.total_principals_granting,
        total_users_with_access=report.total_users_with_access,
        sensitive_fields=fields, principals=principals,
    ).model_dump(mode="json")


def _to_proposal(pin: ProposalIn) -> Proposal:
    """Convert the JSON-friendly input (field grants keyed 'Object.Field') into the
    dataclass proposal the pure verifier consumes."""
    def split_field(key: str) -> tuple[str, str]:
        obj, _, fld = key.partition(".")
        if not fld:
            raise ProposalError(f"field_grants key {key!r} must be 'Object.Field'")
        return obj, fld

    return Proposal(
        permission_sets=tuple(
            ProposedPermissionSet(
                key=ps.key,
                object_grants=dict(ps.object_grants),
                field_grants={split_field(k): v for k, v in ps.field_grants.items()},
                system_grants=frozenset(ps.system_grants),
                compose_from=tuple(ps.compose_from),
                is_muting=ps.is_muting,
            )
            for ps in pin.permission_sets
        ),
        groups=tuple(
            ProposedGroup(key=g.key, component_keys=tuple(g.component_keys)) for g in pin.groups
        ),
        assignments=tuple(
            ProposedAssignment(
                user_id=a.user_id, base_key=a.base_key,
                permission_set_keys=tuple(a.permission_set_keys),
                group_keys=tuple(a.group_keys),
            )
            for a in pin.assignments
        ),
    )


@mcp.tool()
async def verify_decomposition(snapshot_id: str, proposal: ProposalIn) -> dict[str, Any]:
    """Formal check: does a proposed base-profile + permission-set/group decomposition
    leave EVERY user's effective permission set unchanged? Returns per-user added/removed
    grants (both must be empty to pass) and any users the plan fails to cover. This is a
    boolean, not a vibe — it either preserves privilege exactly or it doesn't."""
    pin = proposal if isinstance(proposal, ProposalIn) else ProposalIn.model_validate(proposal)
    with readonly() as conn:
        if not queries.snapshot_exists(conn, snapshot_id):
            return {"error": f"no snapshot {snapshot_id!r}. Run list_snapshots to see valid ids."}
        snap = queries.load_snapshot_data(conn, snapshot_id)

    try:
        result = _verify_decomposition(_to_proposal(pin), snap)
    except ProposalError as exc:
        return {"error": f"invalid proposal: {exc}"}

    changes = [
        UserDeltaOut(user_id=d.user_id, added=d.added, removed=d.removed) for d in result.changes
    ]
    payload = json.dumps([c.model_dump() for c in changes], default=str)
    total_reported = result.users_with_changes + result.users_not_covered
    return VerifyReport(
        budget=_budget(len(changes), max(total_reported, len(changes)), payload,
                       "changes are worst-delta first; raise the proposal's coverage to see fewer"),
        warnings=result.warnings, snapshot_id=snapshot_id,
        verified=result.verified, users_checked=result.users_checked,
        users_unchanged=result.users_unchanged, users_with_changes=result.users_with_changes,
        users_not_covered=result.users_not_covered, changes=changes,
        not_covered_sample=result.not_covered_sample,
    ).model_dump(mode="json")


@mcp.tool()
async def propose_decomposition(
    snapshot_id: str, threshold: float = 0.85, target_base_count: int | None = None
) -> dict[str, Any]:
    """Propose a thin-base-profile + permission-set decomposition. The STRUCTURE is
    computed deterministically (cluster the profiles, derive each cluster's shared base
    and each profile's deviation) and is **run through verify_decomposition before it is
    returned** — if it doesn't preserve every user's effective permissions, you get the
    failure, not the proposal. Names and rationale are deliberately NOT provided: the
    tool returns placeholder keys plus each base's member profile names and shared grants
    as raw material for YOU to name in the customer's vocabulary and justify."""
    with readonly() as conn:
        if not queries.snapshot_exists(conn, snapshot_id):
            return {"error": f"no snapshot {snapshot_id!r}. Run list_snapshots to see valid ids."}
        snap = queries.load_snapshot_data(conn, snapshot_id)

    result = _propose_decomposition(snap, threshold=threshold, target_base_count=target_base_count)

    bases = [
        BaseProposalOut(
            key=b.key, member_profile_ids=b.member_profile_ids, member_names=b.member_names,
            user_count=b.user_count, object_grant_sample=b.object_grant_sample,
            shared_grant_count=b.shared_grant_count,
            within_cluster_differences=b.within_cluster_differences,
        )
        for b in result.bases
    ]
    devs = [
        DeviationProposalOut(
            key=d.key, profile_id=d.profile_id, profile_name=d.profile_name,
            grant_count=d.grant_count, object_grant_sample=d.object_grant_sample,
        )
        for d in result.deviations
    ]

    failure: VerifyReport | None = None
    if not result.verified and result.verify_result is not None:
        vr = result.verify_result
        failure = VerifyReport(
            budget=Budget(shown=len(vr.changes), total=max(1, vr.users_with_changes),
                          est_tokens=400),
            snapshot_id=snapshot_id, verified=False, users_checked=vr.users_checked,
            users_unchanged=vr.users_unchanged, users_with_changes=vr.users_with_changes,
            users_not_covered=vr.users_not_covered,
            changes=[UserDeltaOut(user_id=d.user_id, added=d.added, removed=d.removed)
                     for d in vr.changes],
            not_covered_sample=vr.not_covered_sample,
        )

    # Truncate the naming material to keep the response bounded; bases first (they're
    # what the model names), largest clusters first.
    bases.sort(key=lambda b: b.user_count, reverse=True)
    bcap, dcap = 30, 40
    shown_bases, shown_devs = bases[:bcap], devs[:dcap]
    payload = json.dumps(
        {"b": [b.model_dump() for b in shown_bases], "d": [d.model_dump() for d in shown_devs]},
        default=str,
    )
    shown, total = len(shown_bases) + len(shown_devs), len(bases) + len(devs)
    return ProposeReport(
        budget=_budget(shown, total, payload,
                       "bases are sorted by user count; name the largest first"),
        warnings=result.warnings, snapshot_id=snapshot_id, verified=result.verified,
        base_count=result.base_count, target_base_count=result.target_base_count,
        bases=shown_bases, deviations=shown_devs, verify_failure=failure,
    ).model_dump(mode="json")


# --------------------------------------------------------------------------- #
# entrypoint
# --------------------------------------------------------------------------- #
def main() -> None:
    global ALLOW_WRITE
    parser = argparse.ArgumentParser(prog="orgintel", description=f"orgintel {__version__}")
    parser.add_argument("--allow-write", action="store_true",
                        help="enable write tools (none exist in P1; scaffolding only)")
    args = parser.parse_args()
    ALLOW_WRITE = args.allow_write or os.environ.get("ORGINTEL_ALLOW_WRITE") == "1"
    mcp.run()


if __name__ == "__main__":
    main()
