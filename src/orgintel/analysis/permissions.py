"""Pure permission-bit helpers. No I/O, no DB, no model. Unit-testable with plain ints."""

from __future__ import annotations

# Object permission bits (DESIGN §2.3): C=1 R=2 E=4 D=8 VA=16 MA=32
OBJ_BITS: tuple[tuple[str, int], ...] = (
    ("C", 1), ("R", 2), ("E", 4), ("D", 8), ("VA", 16), ("MA", 32),
)
# Field permission bits: R=1 E=2
FIELD_BITS: tuple[tuple[str, int], ...] = (("R", 1), ("E", 2))

OBJ_LEGEND: dict[str, str] = {
    "C": "Create", "R": "Read", "E": "Edit",
    "D": "Delete", "VA": "ViewAll", "MA": "ModifyAll",
}


def object_mask(
    create: bool, read: bool, edit: bool, delete: bool, view_all: bool, modify_all: bool
) -> int:
    flags = (create, read, edit, delete, view_all, modify_all)
    return sum(bit for (_, bit), on in zip(OBJ_BITS, flags, strict=True) if on)


def field_mask(read: bool, edit: bool) -> int:
    return (1 if read else 0) | (2 if edit else 0)


def format_obj_mask(mask: int) -> str:
    """35 -> 'CRMA' style. 0 -> '-'."""
    if mask == 0:
        return "-"
    return "".join(label for label, bit in OBJ_BITS if mask & bit)


def format_field_mask(mask: int) -> str:
    """0 -> '-', 1 -> 'R', 3 -> 'RE'."""
    if mask == 0:
        return "-"
    return "".join(label for label, bit in FIELD_BITS if mask & bit)
