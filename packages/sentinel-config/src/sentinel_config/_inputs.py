"""Snapshot-wide steps (ADR 0015 §1, §2, §5, §6.3 step 1, Amendment 1 A1.6).

The environment switch, duplicates, completeness, names that are not UTF-8, and the
classification of every name that is not one of this service's flags: another service's
secret, an ambient variable, or an unknown name with a registered prefix.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from sentinel_config._names import (
    ENV_FLAG,
    ENVIRONMENTS,
    FILE_SUFFIX,
    REGISTERED_PREFIXES,
    WHOLE_SNAPSHOT,
)
from sentinel_config.findings import Code, Finding, Level
from sentinel_config.parsing import has_bad_char
from sentinel_config.registry import Flag, Registry
from sentinel_config.snapshot import Snapshot


# Codes §2 makes warnings in dev and errors in test and prod.
def relaxed_in_dev(env: str) -> Level:
    return Level.WARNING if env == "dev" else Level.ERROR


def relaxed_outside_prod(env: str) -> Level:
    return Level.ERROR if env == "prod" else Level.WARNING


@dataclass(frozen=True, slots=True)
class Inputs:
    """Each UTF-8 name present exactly once, with its value; and the names seen more than once."""

    present: Mapping[str, str]
    duplicated: frozenset[str]
    has_bad_name: bool

    def value(self, name: str) -> str | None:
        """The value, with empty meaning unset (§6.3 step 2)."""
        value = self.present.get(name)
        return value or None


def split(snapshot: Snapshot) -> Inputs:
    names = [n for n, _ in snapshot.pairs if not has_surrogate(n)]
    counts = Counter(names)
    present = {n: v for n, v in snapshot.pairs if counts.get(n) == 1}
    return Inputs(
        present=MappingProxyType(present),
        duplicated=frozenset(n for n, c in counts.items() if c > 1),
        has_bad_name=len(names) != len(snapshot.pairs),
    )


def has_surrogate(name: str) -> bool:
    return any("\ud800" <= c <= "\udfff" for c in name)


@dataclass(frozen=True, slots=True)
class Environment:
    name: str  # dev, test or prod: what the snapshot is evaluated as
    source: str  # env, default or invalid (the summary's environment_source)
    findings: frozenset[Finding]


def environment(inputs: Inputs, registry: Registry, service: str) -> Environment:
    """§1: exactly dev, test or prod; unset or empty is prod with a warning; else prod."""
    findings: set[Finding] = set()
    raw = inputs.value(ENV_FLAG)
    if ENV_FLAG in inputs.duplicated:
        name, source = "prod", "invalid"  # duplicate_env is reported with every duplicate
    elif raw is None:
        name, source = "prod", "default"
        findings.add(Finding(Level.WARNING, Code.ENV_DEFAULTED, ENV_FLAG))
    elif raw in ENVIRONMENTS and not has_bad_char(raw):
        name, source = raw, "env"
    else:
        name, source = "prod", "invalid"
        findings.add(Finding(Level.ERROR, Code.INVALID_ENV, ENV_FLAG))
    if name not in registry.services[service]:
        findings.add(Finding(Level.ERROR, Code.FORBIDDEN_IN_ENV, ENV_FLAG))
    return Environment(name, source, frozenset(findings))


def snapshot_findings(snapshot: Snapshot, inputs: Inputs, env: str) -> set[Finding]:
    """Duplicates (always errors), an incomplete block, and names that are not UTF-8."""
    findings = {Finding(Level.ERROR, Code.DUPLICATE_ENV, n) for n in inputs.duplicated}
    if not snapshot.raw_block:
        findings.add(Finding(relaxed_in_dev(env), Code.SNAPSHOT_INCOMPLETE, WHOLE_SNAPSHOT))
    if inputs.has_bad_name:
        findings.add(Finding(Level.ERROR, Code.TYPE_ERROR, WHOLE_SNAPSHOT))
    return findings


def registered_target(name: str, registry: Registry) -> Flag | None:
    """The entry a name sets: the flag itself, or the secret whose file form it is."""
    flag = registry.by_name.get(name)
    if flag is not None:
        return flag
    base = name.removesuffix(FILE_SUFFIX)
    flag = registry.by_name.get(base) if base != name else None
    return flag if flag is not None and flag.secret else None


def _ambient(name: str, registry: Registry) -> bool:
    ambient = registry.ambient
    return (
        name in ambient.exact
        or name.upper() in ambient.any_case
        or name.startswith(ambient.prefixes)
        or name.endswith(ambient.suffixes_unregistered)
    )


def classify(inputs: Inputs, registry: Registry, service: str, env: str) -> set[Finding]:
    """Findings for names that are not this service's flags (§2, §5)."""
    findings: set[Finding] = set()
    for name, value in inputs.present.items():
        if name == ENV_FLAG:
            continue
        flag = registered_target(name, registry)
        if flag is not None:
            if service not in flag.owners and flag.secret and value:
                findings.add(Finding(relaxed_outside_prod(env), Code.FOREIGN_SECRET, flag.name))
            continue  # this service's flag, or another service's non-secret flag
        if _ambient(name, registry):
            findings.add(Finding(relaxed_in_dev(env), Code.AMBIENT_FORBIDDEN, name))
        elif name.upper().startswith(REGISTERED_PREFIXES):
            findings.add(Finding(relaxed_in_dev(env), Code.UNKNOWN_PREFIXED, name))
    return findings
