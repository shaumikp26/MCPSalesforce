"""Diff algorithm — pure, tested with plain dataclasses (no network, no DB)."""

from orgintel.analysis.diff import PrincipalPerms, diff_principals
from orgintel.analysis.permissions import field_mask, object_mask


def _p(pid: str, objs: dict[str, int], flds: dict[tuple[str, str], int],
       sysp: set[str] | None = None) -> PrincipalPerms:
    return PrincipalPerms(
        principal_id=pid, object_masks=objs, field_masks=flds,
        system_perms=frozenset(sysp or set()), setup_access={},
    )


def test_identical_principals_collapse() -> None:
    r = object_mask(True, True, False, False, False, False)
    a = _p("a", {"Account": r}, {("Account", "SSN__c"): field_mask(True, False)})
    b = _p("b", {"Account": r}, {("Account", "SSN__c"): field_mask(True, False)})
    d = diff_principals(a, b)
    assert d.identical_objects == 1
    assert d.object_diffs == []


def test_diff_is_symmetric_in_magnitude() -> None:
    a = _p("a", {"Account": object_mask(True, True, True, False, False, False)}, {})
    b = _p("b", {"Account": object_mask(False, True, False, False, False, False)}, {})
    ab = diff_principals(a, b)
    ba = diff_principals(b, a)
    assert ab.objects_differing == ba.objects_differing == 1


def test_fields_group_by_signature() -> None:
    # A grants RE on 3 Account fields; B grants nothing. Expect ONE group of 3.
    re = field_mask(True, True)
    a = _p("a", {}, {("Account", "f1"): re, ("Account", "f2"): re, ("Account", "f3"): re})
    b = _p("b", {}, {})
    d = diff_principals(a, b)
    assert len(d.object_diffs) == 1
    od = d.object_diffs[0]
    assert len(od.field_groups) == 1
    g = od.field_groups[0]
    assert g.field_count == 3
    assert g.a_perm == "RE"
    assert g.b_perm == "-"


def test_all_permissionable_flag() -> None:
    re = field_mask(True, False)
    a = _p("a", {}, {("Claim__c", "f1"): re, ("Claim__c", "f2"): re})
    b = _p("b", {}, {})
    d = diff_principals(a, b, permissionable_counts={"Claim__c": 2})
    assert d.object_diffs[0].field_groups[0].all_permissionable is True


def test_sample_fields_capped_at_10() -> None:
    re = field_mask(True, False)
    a = _p("a", {}, {("Account", f"f{i}"): re for i in range(25)})
    b = _p("b", {}, {})
    d = diff_principals(a, b)
    assert d.object_diffs[0].field_groups[0].field_count == 25
    assert len(d.object_diffs[0].field_groups[0].sample_fields) == 10


def test_system_perms_symmetric_difference() -> None:
    a = _p("a", {}, {}, sysp={"ModifyAllData", "ViewAllData"})
    b = _p("b", {}, {}, sysp={"ViewAllData", "ManageUsers"})
    d = diff_principals(a, b)
    assert d.system_only_a == ["ModifyAllData"]
    assert d.system_only_b == ["ManageUsers"]
