"""Permission diff — the P1 workhorse (DESIGN §3.6). Pure function over plain
dataclasses; server.py shapes the result into the pydantic PermissionDiff.

The compression that makes this fit in a context window: differing fields are grouped
by their (a_perm, b_perm) signature. '47 fields where A has RE and B has nothing' is one
group, not 47 rows — and that shape is exactly what a permission set should become.

Field semantics that a naive diff gets wrong (DESIGN §2.3): a missing field_perms row
means NO ACCESS, and Salesforce only creates rows for *permissionable* fields. So the
universe of fields to compare is (fields A grants) union (fields B grants); a field
neither grants is identical-at-zero and never reported.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .permissions import format_field_mask, format_obj_mask


@dataclass(frozen=True)
class PrincipalPerms:
    """One principal's permissions, already resolved to masks. In P1 this is a single
    profile or permission set (PSG resolution is P2's effective_permissions)."""

    principal_id: str
    # sobject_type -> object permission mask
    object_masks: dict[str, int]
    # (sobject_type, field_name) -> field permission mask
    field_masks: dict[tuple[str, str], int]
    system_perms: frozenset[str]
    # setup_entity_id -> (type, name)
    setup_access: dict[str, tuple[str, str | None]]


@dataclass(frozen=True)
class FieldGroupResult:
    a_perm: str
    b_perm: str
    field_count: int
    sample_fields: list[str]
    all_permissionable: bool


@dataclass(frozen=True)
class ObjectDiffResult:
    sobject_type: str
    a_object_perm: str
    b_object_perm: str
    object_perm_differs: bool
    field_groups: list[FieldGroupResult]
    fields_identical: int


@dataclass
class DiffResult:
    object_diffs: list[ObjectDiffResult] = field(default_factory=list)
    objects_only_a: int = 0
    objects_only_b: int = 0
    objects_differing: int = 0
    identical_objects: int = 0
    system_only_a: list[str] = field(default_factory=list)
    system_only_b: list[str] = field(default_factory=list)
    # (setup_entity_type, setup_entity_name, setup_entity_id)
    setup_only_a: list[tuple[str, str | None, str]] = field(default_factory=list)
    setup_only_b: list[tuple[str, str | None, str]] = field(default_factory=list)


_SAMPLE_CAP = 10


def diff_principals(
    a: PrincipalPerms,
    b: PrincipalPerms,
    *,
    permissionable_counts: dict[str, int] | None = None,
) -> DiffResult:
    """Symmetric difference. ``permissionable_counts`` maps sobject -> number of
    permissionable fields, used to flag 'all fields on this object' groups."""
    result = DiffResult()

    all_objects = set(a.object_masks) | set(b.object_masks) | {
        obj for obj, _ in a.field_masks
    } | {obj for obj, _ in b.field_masks}

    a_fields_by_obj: dict[str, dict[str, int]] = defaultdict(dict)
    for (obj, fname), mask in a.field_masks.items():
        a_fields_by_obj[obj][fname] = mask
    b_fields_by_obj: dict[str, dict[str, int]] = defaultdict(dict)
    for (obj, fname), mask in b.field_masks.items():
        b_fields_by_obj[obj][fname] = mask

    for obj in all_objects:
        a_obj = a.object_masks.get(obj, 0)
        b_obj = b.object_masks.get(obj, 0)
        obj_differs = a_obj != b_obj

        a_flds = a_fields_by_obj.get(obj, {})
        b_flds = b_fields_by_obj.get(obj, {})
        every_field = set(a_flds) | set(b_flds)

        # Group differing fields by (a_perm, b_perm) signature.
        groups: dict[tuple[int, int], list[str]] = defaultdict(list)
        identical = 0
        for fname in every_field:
            am = a_flds.get(fname, 0)
            bm = b_flds.get(fname, 0)
            if am == bm:
                identical += 1
            else:
                groups[(am, bm)].append(fname)

        if not obj_differs and not groups:
            result.identical_objects += 1
            continue

        if a_obj and not b_obj and not b_flds:
            result.objects_only_a += 1
        elif b_obj and not a_obj and not a_flds:
            result.objects_only_b += 1
        else:
            result.objects_differing += 1

        pcount = (permissionable_counts or {}).get(obj)
        field_groups: list[FieldGroupResult] = []
        for (am, bm), names in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            names.sort()
            field_groups.append(
                FieldGroupResult(
                    a_perm=format_field_mask(am),
                    b_perm=format_field_mask(bm),
                    field_count=len(names),
                    sample_fields=names[:_SAMPLE_CAP],
                    all_permissionable=pcount is not None and len(names) == pcount,
                )
            )

        result.object_diffs.append(
            ObjectDiffResult(
                sobject_type=obj,
                a_object_perm=format_obj_mask(a_obj),
                b_object_perm=format_obj_mask(b_obj),
                object_perm_differs=obj_differs,
                field_groups=field_groups,
                fields_identical=identical,
            )
        )

    # Sort by magnitude of difference — biggest divergence first.
    result.object_diffs.sort(
        key=lambda od: (od.object_perm_differs, sum(g.field_count for g in od.field_groups)),
        reverse=True,
    )

    result.system_only_a = sorted(a.system_perms - b.system_perms)
    result.system_only_b = sorted(b.system_perms - a.system_perms)

    for sid in a.setup_access.keys() - b.setup_access.keys():
        typ, name = a.setup_access[sid]
        result.setup_only_a.append((typ, name, sid))
    for sid in b.setup_access.keys() - a.setup_access.keys():
        typ, name = b.setup_access[sid]
        result.setup_only_b.append((typ, name, sid))
    result.setup_only_a.sort()
    result.setup_only_b.sort()

    return result
