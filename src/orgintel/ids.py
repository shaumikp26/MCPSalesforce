"""Minimal ULID: sortable, 26-char Crockford base32, no external dependency.
Timestamp-prefixed so snapshot_ids sort chronologically."""

from __future__ import annotations

import os
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _encode(value: int, length: int) -> str:
    out = ""
    for _ in range(length):
        value, rem = divmod(value, 32)
        out = _CROCKFORD[rem] + out
    return out


def new_ulid() -> str:
    ms = int(time.time() * 1000)
    rand = int.from_bytes(os.urandom(10), "big")
    return _encode(ms, 10) + _encode(rand, 16)
