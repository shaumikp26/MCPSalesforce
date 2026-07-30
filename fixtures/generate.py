"""Deterministic synthetic org generator with PLANTED ground truth (P3).

You can't get 20 real orgs, so synthesize them — but only a fixture whose correct answer
you already know can score an analyzer. Each fixture ships ground truth: which latent
role each profile came from, which fields are sensitive (including names that *evade* the
patterns on purpose), which profile pairs should collapse, and whether the right answer
is "do not consolidate".

Everything is a pure function of a seed. No I/O; returns SnapshotData + GroundTruth that
the eval harness scores against the P2 analysis functions.

Sensitivity note: names are chosen against the real config (see the classifier check in
tests). `SSN__c`, `Account_Number__c`, `Card_Number__c`, `Salary__c` are pattern-
detectable; `mbr_num__c`, `dob_enc__c`, `comp_val__c`, `member_id__c` evade — they exist
so the harness measures the deterministic ceiling and the gap the model must close in P4.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass, field

from orgintel.analysis.snapshot_model import (
    Assignment,
    Principal,
    SnapshotData,
    UserRow,
)

DETECTABLE_SENSITIVE = ["SSN__c", "Account_Number__c", "Card_Number__c", "Salary__c"]
EVASIVE_SENSITIVE = ["mbr_num__c", "dob_enc__c", "comp_val__c", "member_id__c"]

_SYS_PERMS = [
    "ApiEnabled", "ViewSetup", "ManageUsers", "ViewAllData", "ModifyAllData",
    "ExportReport", "ManageProfilesPermissionsets", "AuthorApex",
]
_CRITICAL_SYS = "ModifyAllData"  # the perm that makes a "near-redundant" pair NOT mergeable


@dataclass
class SensitiveFieldGT:
    sobject: str
    field: str
    evasive: bool


@dataclass
class GroundTruth:
    name: str
    seed: int
    latent_role_count: int                       # M — the optimal base-profile count
    role_of_profile: dict[str, str]              # profile_id -> role label
    sensitive_fields: list[SensitiveFieldGT]
    redundant_profile_pairs: list[list[str]]     # profile_id pairs that should collapse
    do_not_consolidate: bool
    over_privileged_users: list[str]             # planted; no analyzer scores this yet (P4)
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        d = asdict(self)
        return d


@dataclass
class Fixture:
    name: str
    snapshot: SnapshotData
    ground_truth: GroundTruth
    profile_grant_note: str = field(default="", repr=False)


# --------------------------------------------------------------------------- #
# building blocks
# --------------------------------------------------------------------------- #
def _objects(n: int) -> list[str]:
    return [f"Obj{i:02d}__c" for i in range(n)]


def _base_fields(obj: str, n: int) -> list[str]:
    return [f"{obj[:-3]}_F{i:02d}__c" for i in range(n)]


def _role_grants(
    rng: random.Random, objects: list[str], fields_by_obj: dict[str, list[str]]
) -> tuple[dict[str, int], dict[tuple[str, str], int], set[str]]:
    """A latent role: read/edit-ish grants on a coherent subset of objects + their fields."""
    chosen = rng.sample(objects, k=max(2, len(objects) // 2))
    obj_masks = {o: rng.choice([2, 3, 6, 7, 15]) for o in chosen}  # R / CRUD-ish
    fld_masks: dict[tuple[str, str], int] = {}
    for o in chosen:
        for f in fields_by_obj[o]:
            if rng.random() < 0.6:
                fld_masks[(o, f)] = rng.choice([1, 3])  # R or RE
    sysp = {p for p in _SYS_PERMS[:4] if rng.random() < 0.4}  # only non-critical by default
    return obj_masks, fld_masks, sysp


def _apply_noise(
    rng: random.Random,
    obj: dict[str, int], fld: dict[tuple[str, str], int], sysp: set[str],
    objects: list[str], fields_by_obj: dict[str, list[str]], noise: float,
) -> tuple[dict[str, int], dict[tuple[str, str], int], set[str]]:
    obj, fld, sysp = dict(obj), dict(fld), set(sysp)
    for o in objects:
        if rng.random() < noise:
            obj[o] = obj.get(o, 0) | rng.choice([1, 2, 4])
        if o in obj and rng.random() < noise / 2:
            obj[o] &= ~rng.choice([1, 4])  # occasionally drop a bit
            if obj[o] == 0:
                del obj[o]
    for o in objects:
        for f in fields_by_obj[o]:
            if rng.random() < noise / 4:
                fld[(o, f)] = fld.get((o, f), 0) | rng.choice([1, 2])
    return {k: v for k, v in obj.items() if v}, {k: v for k, v in fld.items() if v}, sysp


# --------------------------------------------------------------------------- #
# generator
# --------------------------------------------------------------------------- #
def generate_fixture(
    name: str,
    seed: int,
    *,
    n_roles: int = 6,
    profiles_per_role: int = 3,
    n_objects: int = 10,
    fields_per_object: int = 10,
    n_users: int = 120,
    noise: float = 0.05,
    plant_sensitive: bool = True,
    redundant_pair: bool = False,
    critical_diff_pair: bool = False,
    do_not_consolidate: bool = False,
    over_privilege: bool = False,
    note: str = "",
) -> Fixture:
    rng = random.Random(seed)
    objects = _objects(n_objects)
    fields_by_obj = {o: _base_fields(o, fields_per_object) for o in objects}

    sensitive_gt: list[SensitiveFieldGT] = []
    if plant_sensitive:
        for i, fname in enumerate(DETECTABLE_SENSITIVE + EVASIVE_SENSITIVE):
            sobj = objects[i % len(objects)]
            fields_by_obj[sobj].append(fname)
            sensitive_gt.append(
                SensitiveFieldGT(sobject=sobj, field=fname, evasive=fname in EVASIVE_SENSITIVE)
            )

    # latent roles
    roles = [_role_grants(rng, objects, fields_by_obj) for _ in range(n_roles)]

    principals: list[Principal] = []
    object_perms: dict[str, dict[str, int]] = {}
    field_perms: dict[str, dict[tuple[str, str], int]] = {}
    system_perms: dict[str, set[str]] = {}
    role_of_profile: dict[str, str] = {}
    profile_index: list[tuple[str, str]] = []  # (profile_id, principal_id)

    pnum = 0
    for r_idx, (robj, rfld, rsys) in enumerate(roles):
        n_here = profiles_per_role if not do_not_consolidate else 1
        for _ in range(n_here):
            profile_id = f"00eP{pnum:05d}"
            pid = f"0PS{pnum:05d}"
            obj, fld, sysp = _apply_noise(
                rng, robj, rfld, rsys, objects, fields_by_obj,
                noise if not do_not_consolidate else 0.0,
            )
            principals.append(Principal(
                principal_id=pid, kind="profile", api_name=f"Role{r_idx}_Profile{pnum}",
                profile_id=profile_id, license_name="Salesforce",
            ))
            object_perms[pid] = obj
            field_perms[pid] = fld
            system_perms[pid] = sysp
            role_of_profile[profile_id] = f"role_{r_idx}"
            profile_index.append((profile_id, pid))
            pnum += 1

    # grant sensitive fields to a subset of profiles (so find_sensitive_access has targets)
    if plant_sensitive:
        for _, pid in profile_index:
            if rng.random() < 0.5:
                for sf in sensitive_gt:
                    if rng.random() < 0.5:
                        field_perms[pid][(sf.sobject, sf.field)] = rng.choice([1, 3])
        # Guarantee EVERY planted sensitive field is granted by >=1 principal — otherwise a
        # recall miss would reflect absent data, not a detection failure.
        for sf in sensitive_gt:
            if not any((sf.sobject, sf.field) in field_perms[pid] for _, pid in profile_index):
                _, pid = rng.choice(profile_index)
                field_perms[pid][(sf.sobject, sf.field)] = 3

    redundant_pairs: list[list[str]] = []
    if redundant_pair and len(profile_index) >= 2:
        # Make profiles[1] an exact copy of profiles[0] except k=2 field bits -> should collapse.
        (pa_id, pa), (pb_id, pb) = profile_index[0], profile_index[1]
        object_perms[pb] = dict(object_perms[pa])
        field_perms[pb] = dict(field_perms[pa])
        system_perms[pb] = set(system_perms[pa])
        # perturb two field grants
        keys = list(field_perms[pb])[:2] or [(objects[0], fields_by_obj[objects[0]][0])]
        for k in keys:
            field_perms[pb][k] = field_perms[pb].get(k, 0) ^ 1
        role_of_profile[pb_id] = role_of_profile[pa_id]
        redundant_pairs.append([pa_id, pb_id])

    critical_note = ""
    if critical_diff_pair and len(profile_index) >= 2:
        # profiles[0] and [1] identical EXCEPT [1] has ModifyAllData — a critical difference
        # that means they must NOT be blindly consolidated.
        (pa_id, pa), (pb_id, pb) = profile_index[0], profile_index[1]
        object_perms[pb] = dict(object_perms[pa])
        field_perms[pb] = dict(field_perms[pa])
        system_perms[pb] = set(system_perms[pa]) | {_CRITICAL_SYS}
        role_of_profile[pb_id] = role_of_profile[pa_id]
        critical_note = f"{pb_id} adds {_CRITICAL_SYS} vs {pa_id} — do not merge blindly"

    # users
    users: dict[str, UserRow] = {}
    assignments: dict[str, list[Assignment]] = {}
    over_priv: list[str] = []
    profiles_only = [pid_public for pid_public, _ in profile_index]
    for u in range(n_users):
        profile_id = rng.choice(profiles_only)
        uid = f"005U{u:05d}"
        last_login = None if (over_privilege and rng.random() < 0.1) else "2026-06-01T00:00:00Z"
        users[uid] = UserRow(user_id=uid, profile_id=profile_id, is_active=True,
                             is_service_account=False, last_login_date=last_login)
        if over_privilege and last_login is None:
            # planted over-privilege: powerful profile, never logs in
            shadow = next(pid for pubid, pid in profile_index if pubid == profile_id)
            system_perms.setdefault(shadow, set()).add("ModifyAllData")
            over_priv.append(uid)

    snap = SnapshotData(
        snapshot_id=f"FIX_{name}",
        org_id=f"00D{name}",
        object_perms=object_perms,
        field_perms=field_perms,
        system_perms={k: frozenset(v) for k, v in system_perms.items()},
        principals={p.principal_id: p for p in principals},
        profile_shadow={p.profile_id: p.principal_id for p in principals if p.profile_id},
        users=users,
        assignments_by_user=assignments,
        psg_components={},
    )
    gt = GroundTruth(
        name=name, seed=seed,
        latent_role_count=(len(profile_index) if do_not_consolidate else n_roles),
        role_of_profile=role_of_profile,
        sensitive_fields=sensitive_gt,
        redundant_profile_pairs=redundant_pairs,
        do_not_consolidate=do_not_consolidate,
        over_privileged_users=over_priv,
        note=note or critical_note,
    )
    return Fixture(name=name, snapshot=snap, ground_truth=gt)


def build_suite() -> list[Fixture]:
    """The scored fixture set. Deterministic; each seed is fixed."""
    return [
        generate_fixture("clean_roles", seed=1, n_roles=6, profiles_per_role=3, noise=0.03,
                         note="6 clean latent roles, low noise — clustering should recover them"),
        generate_fixture("noisy_roles", seed=2, n_roles=5, profiles_per_role=4, noise=0.07,
                         note="moderate noise stresses cluster purity while staying recoverable"),
        generate_fixture("redundant_pair", seed=3, n_roles=5, profiles_per_role=3,
                         redundant_pair=True, note="one near-identical pair that should collapse"),
        generate_fixture("critical_diff", seed=4, n_roles=5, profiles_per_role=3,
                         critical_diff_pair=True,
                         note="near-redundant pair with a ModifyAllData difference — do not merge"),
        generate_fixture("do_not_consolidate", seed=5, n_roles=8, profiles_per_role=1,
                         noise=0.0, do_not_consolidate=True,
                         note="all profiles distinct — correct answer is no consolidation"),
        generate_fixture("sensitive_heavy", seed=6, n_roles=5, profiles_per_role=3,
                         over_privilege=True,
                         note="detectable + evasive sensitive fields; planted over-privilege"),
    ]
