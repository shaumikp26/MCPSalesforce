"""Fails the build if source touches a Salesforce write path (DESIGN §5). The store
uses SQL INSERT into DuckDB — that's local, not the org — so we scan only for
Salesforce *transport* write signals: the ingest Bulk endpoint and HTTP write verbs
against Salesforce paths. Kept deliberately simple so the guarantee is legible."""

from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "orgintel"

# Substrings that would indicate a Salesforce write. jobs/ingest is the Bulk write API;
# Metadata/Tooling write endpoints, composite writes, and CLI deploys are forbidden.
# (sobjects/{name}/describe is a READ and intentionally not listed.)
FORBIDDEN_SUBSTRINGS = [
    "jobs/ingest",
    "/composite",
    "deploy start",
    "sf project deploy",
    "sf data create",
    "sf data update",
    "sf data delete",
]


def _sources() -> list[Path]:
    return list(SRC.rglob("*.py"))


def _strip_comments(text: str) -> str:
    """Remove Python line comments so a comment *naming* a blocked endpoint (as the
    transport allowlist does) doesn't trip the scan. Coarse but sufficient — these
    endpoint strings never legitimately contain a '#'."""
    out = []
    for line in text.splitlines():
        code = line.split("#", 1)[0]
        out.append(code)
    return "\n".join(out)


def test_no_salesforce_write_endpoints_in_source() -> None:
    offenders: list[str] = []
    for path in _sources():
        code = _strip_comments(path.read_text())
        for needle in FORBIDDEN_SUBSTRINGS:
            if needle in code:
                offenders.append(f"{path.name}: {needle!r}")
    assert not offenders, f"forbidden Salesforce write signals found: {offenders}"


def test_no_delete_verb_against_transport() -> None:
    # The AsyncClient exposes get/post only; assert no `.delete(`/`.patch(`/`.put(` calls.
    offenders: list[str] = []
    for path in _sources():
        text = path.read_text()
        for verb in (".delete(", ".patch(", ".put("):
            if verb in text:
                offenders.append(f"{path.name}: {verb}")
    assert not offenders, f"HTTP write-verb calls found: {offenders}"
