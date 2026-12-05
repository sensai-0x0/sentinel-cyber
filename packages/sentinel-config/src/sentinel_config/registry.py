"""The flag registry (ADR 0015 §6), embedded as package data and parsed into frozen types.

`flags.json` beside this module is byte-identical to `schemas/config/v1/flags.json` (a test and
the flags gate compare them). The schema and the gate validate its shape; this loader parses it
strictly (no duplicate key, no float) and refuses anything it cannot type.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Final

from sentinel_config._names import (
    DEV_INSECURE_FLAG,
    ENV_FLAG,
    ENVIRONMENTS,
    OPENCTI_URL_FLAG,
    STAGE_PREFIX,
    STAGES,
    SYNTHETIC_FLAG,
    TEST_HOSTS_FLAG,
)

REGISTRY_VERSION: Final = 1

# A typed flag value: bool, int (int and duration_ms), str (string, enum, url, path) or a list.
type Value = bool | int | str | tuple[str, ...]


class FlagType(StrEnum):
    BOOL = "bool"
    INT = "int"
    DURATION_MS = "duration_ms"
    STRING = "string"
    ENUM = "enum"
    URL = "url"
    PATH = "path"
    LIST = "list"


class Check(StrEnum):
    CA_FILE = "ca_file"
    LOG_FILTER = "log_filter"
    SHA256_HEX = "sha256_hex"
    EGRESS_PROXY = "egress_proxy"
    HOSTNAME = "hostname"


class Status(StrEnum):
    ACTIVE = "active"
    RESERVED = "reserved"
    DEPRECATED = "deprecated"


class RequirementKind(StrEnum):
    """§6.2 and Amendment 1: the four forms of a `requires` item."""

    VALUE = "value"  # a bare name: unmet when the flag has no effective value
    NOT_VALUES = "not_values"  # unmet when the effective value is listed
    EXPLICIT = "explicit"  # met only by a value present in the snapshot
    FROM_FILE = "from_file"  # met only by <NAME>_FILE read without error


@dataclass(frozen=True, slots=True)
class Requirement:
    flag: str
    kind: RequirementKind
    not_values: tuple[Value, ...] = ()


@dataclass(frozen=True, slots=True)
class EnvRule:
    default: Value | None = None
    required: bool = False
    forbidden: bool = False
    allowed_values: tuple[Value, ...] | None = None
    requires: tuple[Requirement, ...] = ()


@dataclass(frozen=True, slots=True)
class Flag:
    name: str
    type: FlagType
    owners: frozenset[str]
    secret: bool
    status: Status
    rules: Mapping[str, EnvRule]
    values: tuple[str, ...] = ()
    schemes: tuple[str, ...] = ()
    insecure_schemes: tuple[str, ...] = ()
    check: Check | None = None
    minimum: int | None = None
    maximum: int | None = None
    replaced_by: str | None = None
    stage: str | None = None
    third_party: bool = False

    def rule(self, environment: str) -> EnvRule:
        return self.rules[environment]


@dataclass(frozen=True, slots=True)
class Ambient:
    exact: frozenset[str]
    any_case: frozenset[str]  # upper case
    prefixes: tuple[str, ...]
    suffixes_unregistered: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Registry:
    version: int
    flags: tuple[Flag, ...]
    by_name: Mapping[str, Flag]
    services: Mapping[str, frozenset[str]]
    ambient: Ambient
    egress_proxy_hosts: frozenset[str]

    def owned(self, service: str) -> tuple[Flag, ...]:
        return tuple(f for f in self.flags if service in f.owners)

    def with_flags(self, extra: Iterable[Flag]) -> Registry:
        """A new registry with `extra` added; a name may not be registered twice."""
        added = tuple(extra)
        for flag in added:
            if flag.name in self.by_name:
                raise ValueError(f"registry entry {flag.name} is already registered")
        flags = tuple(sorted((*self.flags, *added), key=lambda f: f.name))
        names = [f.name for f in flags]
        if len(set(names)) != len(names):
            raise ValueError("registry overlay repeats a name")
        return Registry(
            version=self.version,
            flags=flags,
            by_name=MappingProxyType({f.name: f for f in flags}),
            services=self.services,
            ambient=self.ambient,
            egress_proxy_hosts=self.egress_proxy_hosts,
        )


# --- strict JSON ---------------------------------------------------------------------------------
def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("registry JSON repeats a key")
        out[key] = value
    return out


def _no_float(text: str) -> Any:  # noqa: ANN401 - json.loads hook
    raise ValueError("registry JSON holds a non-integer number")


def strict_loads(data: bytes) -> Any:  # noqa: ANN401 - a JSON document
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_float=_no_float,
        parse_constant=_no_float,
    )


# --- typing the JSON ----------------------------------------------------------------------------
def _value(raw: object, flag_type: FlagType) -> Value:
    if flag_type is FlagType.LIST:
        if not isinstance(raw, list) or not all(isinstance(i, str) for i in raw):
            raise TypeError("a list value is an array of strings")
        return tuple(raw)
    if flag_type is FlagType.BOOL:
        if not isinstance(raw, bool):
            raise TypeError("a bool value is true or false")
        return raw
    if flag_type in {FlagType.INT, FlagType.DURATION_MS}:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise TypeError("an int value is an integer")
        return raw
    if not isinstance(raw, str):
        raise TypeError("a string value is a string")
    return raw


def _scalar(raw: object) -> Value:
    if isinstance(raw, bool | int | str):
        return raw
    raise TypeError("a not_values item is a string, boolean or integer")


def _requirement(raw: object) -> Requirement:
    if isinstance(raw, str):
        return Requirement(raw, RequirementKind.VALUE)
    if not isinstance(raw, Mapping):
        raise TypeError("a requires item is a name or an object")
    flag = str(raw["flag"])
    if "not_values" in raw:
        return Requirement(
            flag, RequirementKind.NOT_VALUES, tuple(_scalar(v) for v in raw["not_values"])
        )
    if raw.get("explicit") is True:
        return Requirement(flag, RequirementKind.EXPLICIT)
    if raw.get("source") == "file":
        return Requirement(flag, RequirementKind.FROM_FILE)
    raise ValueError("unknown requires form")


def _rule(raw: Mapping[str, Any], flag_type: FlagType) -> EnvRule:
    allowed = raw.get("allowed_values")
    return EnvRule(
        default=_value(raw["default"], flag_type) if "default" in raw else None,
        required=raw.get("required") is True,
        forbidden=raw.get("forbidden") is True,
        allowed_values=None if allowed is None else tuple(_value(v, flag_type) for v in allowed),
        requires=tuple(_requirement(r) for r in raw.get("requires", ())),
    )


def _strings(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(i, str) for i in raw):
        raise TypeError("expected an array of strings")
    return tuple(raw)


def _optional_int(raw: object) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise TypeError("a bound is an integer")
    return raw


def parse_flag(raw: Mapping[str, Any]) -> Flag:
    """One registry entry. Raises ValueError naming the entry, never a value."""
    name = str(raw.get("name", "?"))
    try:
        flag_type = FlagType(raw["type"])
        return Flag(
            name=name,
            type=flag_type,
            owners=frozenset(_strings(raw["owners"])),
            secret=raw["secret"] is True,
            status=Status(raw["status"]),
            rules=MappingProxyType({e: _rule(raw["env"][e], flag_type) for e in ENVIRONMENTS}),
            values=_strings(raw.get("values", [])),
            schemes=_strings(raw.get("schemes", [])),
            insecure_schemes=_strings(raw.get("insecure_schemes", [])),
            check=Check(raw["check"]) if "check" in raw else None,
            minimum=_optional_int(raw.get("minimum")),
            maximum=_optional_int(raw.get("maximum")),
            replaced_by=raw.get("replaced_by"),
            stage=raw.get("stage"),
            third_party=raw.get("read_by") == "third_party",
        )
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"registry entry {name} is malformed: {error}") from None


def parse_registry(document: Mapping[str, Any]) -> Registry:
    if document.get("registry_version") != REGISTRY_VERSION:
        raise ValueError(f"registry_version is not {REGISTRY_VERSION}")
    flags = tuple(parse_flag(f) for f in document["flags"])
    ambient = document["ambient"]
    return Registry(
        version=REGISTRY_VERSION,
        flags=flags,
        by_name=MappingProxyType({f.name: f for f in flags}),
        services=MappingProxyType(
            {s: frozenset(_strings(v["environments"])) for s, v in document["services"].items()}
        ),
        ambient=Ambient(
            exact=frozenset(_strings(ambient["exact"])),
            any_case=frozenset(n.upper() for n in _strings(ambient["any_case"])),
            prefixes=_strings(ambient["prefixes"]),
            suffixes_unregistered=_strings(ambient["suffixes_unregistered"]),
        ),
        egress_proxy_hosts=frozenset(_strings(document["egress_proxy_hosts"])),
    )


def _check_synthetic_hosts(registry: Registry) -> None:
    """§3, the third key: synthetic publishing in test requires a list of host names.

    The same refusal as crates/sentinel-config (RegistryError::Roles), so both libraries load,
    or refuse, the same registry.
    """
    requires = registry.by_name[SYNTHETIC_FLAG].rule("test").requires
    targets = (registry.by_name.get(r.flag) for r in requires)
    if not any(
        t is not None and t.type is FlagType.LIST and t.check is Check.HOSTNAME for t in targets
    ):
        raise ValueError(
            f"registry: {SYNTHETIC_FLAG} in test must require a list flag with the hostname check"
        )


def check_roles(registry: Registry) -> None:
    """The names the ADR gives a fixed meaning are registered with the type it gives them."""
    expected: Sequence[tuple[str, FlagType]] = (
        (ENV_FLAG, FlagType.ENUM),
        (DEV_INSECURE_FLAG, FlagType.BOOL),
        (SYNTHETIC_FLAG, FlagType.BOOL),
        (OPENCTI_URL_FLAG, FlagType.URL),
        (TEST_HOSTS_FLAG, FlagType.LIST),
        *((STAGE_PREFIX + stage, FlagType.ENUM) for stage in STAGES),
    )
    for name, flag_type in expected:
        flag = registry.by_name.get(name)
        if flag is None or flag.type is not flag_type or flag.secret:
            raise ValueError(f"registry: {name} must be a registered non-secret {flag_type}")
    _check_synthetic_hosts(registry)
    if registry.by_name[ENV_FLAG].values != ENVIRONMENTS:
        raise ValueError(f"registry: {ENV_FLAG} must have the values {', '.join(ENVIRONMENTS)}")
    for stage in STAGES:
        if registry.by_name[STAGE_PREFIX + stage].stage != stage:
            raise ValueError(f"registry: {STAGE_PREFIX}{stage} must have stage {stage}")
    if set(registry.services) != {s for f in registry.flags for s in f.owners} | set(
        registry.services
    ):
        raise ValueError("registry: a flag names an owner that is not a service")


def embedded_bytes() -> bytes:
    return resources.files("sentinel_config").joinpath("flags.json").read_bytes()


@cache
def embedded() -> Registry:
    """The registry every service evaluates. Overlays exist only in `_overlay`, for tests."""
    registry = parse_registry(strict_loads(embedded_bytes()))
    check_roles(registry)
    return registry
