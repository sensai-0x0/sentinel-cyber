"""Rules across flags (ADR 0015 §3, §6.3 step 4, §6.4, Amendment 1 A1.1).

Deprecated aliases, `requires` in its four forms, the three-key rule for synthetic publishing,
and names the service asks for that it does not own.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from sentinel_config._flag import FlagState, RawInput, contains
from sentinel_config._inputs import relaxed_outside_prod
from sentinel_config._names import OPENCTI_URL_FLAG, SYNTHETIC_FLAG, TEST_HOSTS_FLAG
from sentinel_config.findings import Code, Finding, Level
from sentinel_config.parsing import parse_url
from sentinel_config.registry import Flag, FlagType, Registry, Requirement, RequirementKind


@dataclass(frozen=True, slots=True)
class Aliased:
    """Raw inputs after deprecated aliases: an accepted alias stands in for its replacement."""

    inputs: Mapping[str, RawInput]
    findings: frozenset[Finding]


def apply_deprecations(flags: Iterable[Flag], inputs: Mapping[str, RawInput], env: str) -> Aliased:
    """§6.4: old name alone (warning, or deprecated_name in prod), same value (deprecated_alias),
    different values (deprecated_conflict). Only an accepted alias feeds its replacement."""
    out = dict(inputs)
    findings: set[Finding] = set()
    for old in flags:
        new = old.replaced_by
        old_raw = inputs.get(old.name, RawInput())
        if new is None or not old_raw.given or new not in out:
            continue
        new_raw = out[new]
        if not new_raw.given:
            findings.add(Finding(relaxed_outside_prod(env), Code.DEPRECATED_NAME, old.name, new))
            if env != "prod":
                out[new] = old_raw
        elif (old_raw.plain, old_raw.file_path) == (new_raw.plain, new_raw.file_path):
            findings.add(Finding(Level.WARNING, Code.DEPRECATED_ALIAS, old.name, new))
        else:
            findings.add(Finding(Level.ERROR, Code.DEPRECATED_CONFLICT, old.name, new))
    return Aliased(out, frozenset(findings))


def _triggers(flag: Flag, state: FlagState) -> bool:
    """§6.3: bool true; an enum other than off; any other type when set, 0 included."""
    if state.error:
        return False
    if flag.type is FlagType.BOOL:
        return state.effective is True
    if flag.type is FlagType.ENUM:
        return state.effective is not None and state.effective != "off"
    return state.given


def _unmet(req: Requirement, target: FlagState | None) -> Code | None:
    """The code an unmet requirement gives, or None when it is met.

    A target with its own error already blocks start, so it is not reported twice.
    """
    if target is not None and target.error and req.kind is not RequirementKind.EXPLICIT:
        return None
    match req.kind:
        case RequirementKind.VALUE:
            met = target is not None and target.effective is not None
        case RequirementKind.NOT_VALUES:
            effective = None if target is None else target.effective
            met = not (
                isinstance(effective, bool | int | str | tuple)
                and contains(req.not_values, effective)
            )
        case RequirementKind.EXPLICIT:
            return None if target is not None and target.given else Code.REQUIRED_MISSING
        case RequirementKind.FROM_FILE:
            met = target is not None and target.file_ok
    return None if met else Code.REQUIRES_UNMET


def requirement_findings(
    flags: Iterable[Flag], states: Mapping[str, FlagState], env: str
) -> set[Finding]:
    """`requires_unmet` on the requiring flag, or `required_missing` on an explicit target."""
    findings: set[Finding] = set()
    for flag in flags:
        state = states.get(flag.name)
        if state is None or not _triggers(flag, state):
            continue
        for req in flag.rule(env).requires:
            code = _unmet(req, states.get(req.flag))
            if code is Code.REQUIRED_MISSING:
                findings.add(Finding(Level.ERROR, code, req.flag, flag.name))
            elif code is not None:
                findings.add(Finding(Level.ERROR, code, flag.name, req.flag))
    return findings


def synthetic_findings(states: Mapping[str, FlagState], env: str) -> set[Finding]:
    """§3, the third key: in test, the OpenCTI URL's host is on the listed test hosts."""
    allow = states.get(SYNTHETIC_FLAG)
    hosts = states.get(TEST_HOSTS_FLAG)
    url_state = states.get(OPENCTI_URL_FLAG)
    if env != "test" or allow is None or allow.error or allow.effective is not True:
        return set()
    if hosts is None or url_state is None or not isinstance(hosts.effective, tuple):
        return set()  # an unset host list is requires_unmet; an unset URL required_missing
    url = parse_url(url_state.effective) if isinstance(url_state.effective, str) else None
    if url is None or url.host not in hosts.effective:
        return {
            Finding(Level.ERROR, Code.SYNTHETIC_HOST_UNLISTED, SYNTHETIC_FLAG, OPENCTI_URL_FLAG)
        }
    return set()


def request_findings(requests: Iterable[str], registry: Registry, service: str) -> set[Finding]:
    """A name the service asks for that is not a registered flag it owns is unregistered."""
    return {
        Finding(Level.ERROR, Code.UNREGISTERED, name)
        for name in requests
        if name not in registry.by_name or service not in registry.by_name[name].owners
    }
