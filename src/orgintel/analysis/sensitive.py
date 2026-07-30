"""find_sensitive_access (P2, exposed as an MCP tool). Pure function.

Every principal that grants read or edit on a field whose name matches a sensitivity
pattern, plus how many *users* actually end up with that access (resolved through
effective permissions, so a grant that muting removes doesn't inflate the count).

Recall must be 1.0 — missing an SSN field is a security incident. Patterns are broad on
purpose; precision can be mediocre. Sensitivity is matched on field name only here
(labels/encryption live in the field catalog, not the permission snapshot).
"""

from __future__ import annotations

from dataclasses import dataclass

from ..config import Config
from .effective import resolve_user_sources
from .permissions import format_field_mask
from .snapshot_model import SnapshotData


@dataclass(frozen=True)
class SensitiveField:
    sobject: str
    field: str
    matched_patterns: list[str]
    principals_granting: int
    users_with_read: int
    users_with_edit: int


@dataclass(frozen=True)
class SensitivePrincipal:
    principal_id: str
    name: str
    kind: str
    sensitive_field_count: int
    sample_fields: list[str]


@dataclass(frozen=True)
class SensitiveAccessResult:
    sensitive_fields: list[SensitiveField]        # by affected users desc
    principals: list[SensitivePrincipal]          # by sensitive field count desc
    total_sensitive_fields: int
    total_principals_granting: int
    total_users_with_access: int
    warnings: list[str]


def _sensitive_keys(snap: SnapshotData, cfg: Config) -> dict[tuple[str, str], list[str]]:
    """Unique (sobject, field) across all principals that match a pattern -> pattern names."""
    seen: set[tuple[str, str]] = set()
    for fields in snap.field_perms.values():
        seen.update(fields.keys())
    out: dict[tuple[str, str], list[str]] = {}
    for sobj, fld in seen:
        matched = cfg.match_field(fld, None, is_encrypted=False)
        if matched:
            out[(sobj, fld)] = matched
    return out


def find_sensitive_access(snap: SnapshotData, cfg: Config) -> SensitiveAccessResult:
    sens = _sensitive_keys(snap, cfg)
    warnings: list[str] = []
    if "field_perms" in snap.partial_tables:
        warnings.append("field_perms is a PARTIAL table — sensitive-access recall is NOT 1.0")

    # Per principal: which sensitive keys it grants, and the mask.
    principal_grants: dict[str, dict[tuple[str, str], int]] = {}
    for pid, fields in snap.field_perms.items():
        hits = {k: m for k, m in fields.items() if k in sens and m}
        if hits:
            principal_grants[pid] = hits

    # Per user: effective mask on each sensitive key (union add, subtract mute).
    read_users: dict[tuple[str, str], set[str]] = {k: set() for k in sens}
    edit_users: dict[tuple[str, str], set[str]] = {k: set() for k in sens}
    users_with_any: set[str] = set()

    for user_id in snap.users:
        src = resolve_user_sources(user_id, snap)
        for key in sens:
            add_mask = 0
            for pid in src.add:
                add_mask |= principal_grants.get(pid, {}).get(key, 0)
            if not add_mask:
                continue
            mute_mask = 0
            for pid in src.mute:
                mute_mask |= snap.field_perms.get(pid, {}).get(key, 0)
            eff = add_mask & ~mute_mask
            if eff & 1:
                read_users[key].add(user_id)
                users_with_any.add(user_id)
            if eff & 2:
                edit_users[key].add(user_id)
                users_with_any.add(user_id)

    principals_per_key: dict[tuple[str, str], int] = dict.fromkeys(sens, 0)
    for grants in principal_grants.values():
        for key in grants:
            principals_per_key[key] += 1

    sensitive_fields = [
        SensitiveField(
            sobject=sobj, field=fld, matched_patterns=sens[(sobj, fld)],
            principals_granting=principals_per_key[(sobj, fld)],
            users_with_read=len(read_users[(sobj, fld)]),
            users_with_edit=len(edit_users[(sobj, fld)]),
        )
        for (sobj, fld) in sens
    ]
    sensitive_fields.sort(
        key=lambda s: (s.users_with_read + s.users_with_edit, s.sobject, s.field), reverse=True
    )

    principals = [
        SensitivePrincipal(
            principal_id=pid,
            name=snap.principals[pid].api_name if pid in snap.principals else pid,
            kind=snap.principals[pid].kind if pid in snap.principals else "unknown",
            sensitive_field_count=len(grants),
            sample_fields=sorted(
                f"{s}.{f} ({format_field_mask(m)})" for (s, f), m in grants.items()
            )[:10],
        )
        for pid, grants in principal_grants.items()
    ]
    principals.sort(key=lambda p: (p.sensitive_field_count, p.name), reverse=True)

    return SensitiveAccessResult(
        sensitive_fields=sensitive_fields,
        principals=principals,
        total_sensitive_fields=len(sens),
        total_principals_granting=len(principal_grants),
        total_users_with_access=len(users_with_any),
        warnings=warnings,
    )
