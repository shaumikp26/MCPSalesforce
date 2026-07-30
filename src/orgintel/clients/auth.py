"""Auth: read an access token from an already-authenticated SFDX org (DESIGN auth
option A). A clean seam is left for JWT bearer flow later, but P1 implements only this.

Security: the subprocess argv is fixed and the alias is passed as a list element, never
string-interpolated into a shell. ``sf org display --json`` prints a LIVE access token,
so its output is never logged and never surfaced in an error message.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass


class AuthError(RuntimeError):
    """SFDX CLI missing, org not authenticated, or the alias is unknown."""


@dataclass(frozen=True)
class OrgAuth:
    org_id: str  # 18-char
    access_token: str  # secret; do not log
    instance_url: str
    username: str
    api_version: str
    is_sandbox: bool


def _to_18(sfid: str) -> str:
    """Normalize a 15-char case-sensitive Id to its 18-char case-insensitive form."""
    if len(sfid) != 15:
        return sfid
    suffix = ""
    for chunk in (sfid[0:5], sfid[5:10], sfid[10:15]):
        bits = sum(1 << i for i, ch in enumerate(chunk) if ch.isupper())
        suffix += "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"[bits]
    return sfid + suffix


async def sfdx_org_auth(alias: str) -> OrgAuth:
    """Resolve auth for an SFDX alias via ``sf org display --json``."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "sf", "org", "display", "--json", "--target-org", alias,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise AuthError(
            "the Salesforce CLI ('sf') was not found on PATH. Install it and run "
            "'sf org login web' to authenticate an org."
        ) from exc

    stdout, _stderr = await proc.communicate()
    if proc.returncode != 0:
        # stderr may echo the command context but not the token; still keep it terse.
        raise AuthError(
            f"'sf org display' failed for alias {alias!r}. Is the org authenticated? "
            f"Try 'sf org list'."
        )

    try:
        payload = json.loads(stdout)["result"]
    except (json.JSONDecodeError, KeyError) as exc:
        raise AuthError(f"could not parse 'sf org display' output for {alias!r}") from exc

    token = payload.get("accessToken")
    instance = payload.get("instanceUrl")
    if not token or not instance:
        raise AuthError(
            f"org {alias!r} has no active access token. Re-authenticate with "
            f"'sf org login web --alias {alias}'."
        )

    return OrgAuth(
        org_id=_to_18(str(payload.get("id", ""))),
        access_token=str(token),
        instance_url=str(instance),
        username=str(payload.get("username", "")),
        api_version=str(payload.get("apiVersion") or payload.get("instanceApiVersion") or "60.0"),
        is_sandbox=bool(payload.get("isSandbox") or "sandbox" in str(instance)),
    )
