"""Loads sensitivity.yaml once and exposes typed, compiled config to the rest of the app."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

_CONFIG_PATH = Path(__file__).parent / "sensitivity.yaml"


@dataclass(frozen=True)
class SensitivityPattern:
    name: str
    regex: re.Pattern[str]
    severity: str


@dataclass(frozen=True)
class Config:
    patterns: tuple[SensitivityPattern, ...]
    encrypted_is_sensitive: bool
    setup_entity_default_types: tuple[str, ...]
    service_account_regex: re.Pattern[str] | None

    def match_field(self, api_name: str, label: str | None, *, is_encrypted: bool) -> list[str]:
        """Return names of every pattern that fires. Recall-first: check name AND label."""
        haystack = f"{api_name} {label or ''}"
        hits = [p.name for p in self.patterns if p.regex.search(haystack)]
        if is_encrypted and self.encrypted_is_sensitive and "encrypted" not in hits:
            hits.append("encrypted")
        return hits

    def is_service_account(self, username: str) -> bool:
        return bool(self.service_account_regex and self.service_account_regex.search(username))


@lru_cache(maxsize=1)
def load_config(path: str | None = None) -> Config:
    raw = yaml.safe_load(Path(path).read_text() if path else _CONFIG_PATH.read_text())
    patterns = tuple(
        SensitivityPattern(
            name=str(p["name"]),
            regex=re.compile(str(p["pattern"]), re.IGNORECASE),
            severity=str(p.get("severity", "medium")),
        )
        for p in raw.get("patterns", [])
    )
    svc = raw.get("service_account_patterns") or []
    svc_regex = re.compile("|".join(f"({s})" for s in svc), re.IGNORECASE) if svc else None
    return Config(
        patterns=patterns,
        encrypted_is_sensitive=bool(raw.get("encrypted_is_sensitive", True)),
        setup_entity_default_types=tuple(raw.get("setup_entity_default_types", [])),
        service_account_regex=svc_regex,
    )
