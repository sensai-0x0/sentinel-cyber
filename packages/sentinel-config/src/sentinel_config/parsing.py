"""Per-type parsing (ADR 0015 §6.3 "Parsing", §6.6, Amendment 1 A1.3).

Nothing is trimmed. A control character or a byte that was not UTF-8 (a surrogate after
surrogateescape) is a type error in every type. Each parser returns the typed value, or None
for a type error; none of them ever echoes the input.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from sentinel_config.registry import Check, Flag, FlagType, Value

MAX_SAFE_INT: Final = 2**53 - 1
MAX_DURATION_MS: Final = 86_400_000
LOG_LEVELS: Final = ("trace", "debug", "info", "warn", "error", "off")

_BAD_CHAR: Final = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_INT: Final = re.compile(r"-?(?:0|[1-9][0-9]*)")
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_HOSTNAME: Final = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
_MAX_HOSTNAME: Final = 253
_SCHEME: Final = re.compile(r"[a-z][a-z0-9+.-]*")
_SEGMENT: Final = r"[a-z_][a-z0-9_]*"
_TARGET: Final = re.compile(rf"{_SEGMENT}(?:(?:::|\.){_SEGMENT})*")


def has_bad_char(raw: str) -> bool:
    """A control character, or a surrogate standing for a byte that was not UTF-8."""
    return _BAD_CHAR.search(raw) is not None


# --- SENTINEL_LOG (§6.6) ------------------------------------------------------------------------
def parse_log_filter(raw: str) -> tuple[tuple[str | None, str], ...] | None:
    """`filter = directive *("," directive)`, `directive = level / target "=" level`.

    Lower-case levels only; a bare target, a numeric level or an empty directive is outside
    the grammar. Returns (target or None, level) pairs.
    """
    directives: list[tuple[str | None, str]] = []
    for directive in raw.split(","):
        if directive in LOG_LEVELS:
            directives.append((None, directive))
            continue
        target, equals, level = directive.partition("=")
        if not equals or level not in LOG_LEVELS or _TARGET.fullmatch(target) is None:
            return None
        directives.append((target, level))
    return tuple(directives)


# --- url ----------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Url:
    """The parts of a URL the rules look at. Never rendered."""

    scheme: str
    host: str
    has_userinfo: bool
    has_query: bool
    has_fragment: bool

    def __repr__(self) -> str:
        return "Url(<redacted>)"


def parse_url(raw: str) -> Url | None:
    """An absolute URL with an authority: printable ASCII, a lower-case scheme and a host.

    A backslash is refused anywhere: WHATWG clients read it as a slash in special schemes, so
    `https://a.example\\@b.example` reaches a.example while urlsplit reports host b.example.
    """
    if not raw.isascii() or any(c.isspace() for c in raw) or "\\" in raw:
        return None
    scheme, sep, rest = raw.partition("://")
    if not sep or _SCHEME.fullmatch(scheme) is None:
        return None
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a port that is not a number in range
    except ValueError:
        return None
    if not parts.netloc or not host:
        return None
    return Url(
        scheme=scheme,
        host=host,
        has_userinfo="@" in parts.netloc,
        has_query="?" in rest,
        has_fragment="#" in rest,
    )


# --- every type ---------------------------------------------------------------------------------
def _int(raw: str, flag: Flag, low: int, high: int) -> int | None:
    if _INT.fullmatch(raw) is None:
        return None
    value = int(raw)
    if flag.minimum is not None:
        low = max(low, flag.minimum)
    if flag.maximum is not None:
        high = min(high, flag.maximum)
    return value if low <= value <= high else None


def _list(raw: str, flag: Flag) -> tuple[str, ...] | None:
    items = raw.split(",")
    if any(not i or any(c.isspace() for c in i) for i in items) or len(set(items)) != len(items):
        return None
    if flag.check is Check.HOSTNAME and not all(
        len(i) <= _MAX_HOSTNAME and _HOSTNAME.fullmatch(i) for i in items
    ):
        return None
    return tuple(items)


def _string(raw: str, flag: Flag) -> str | None:
    if flag.check is Check.SHA256_HEX and _SHA256.fullmatch(raw) is None:
        return None
    if flag.check is Check.LOG_FILTER and parse_log_filter(raw) is None:
        return None
    return raw


def _url(raw: str, flag: Flag) -> str | None:
    url = parse_url(raw)
    if url is None or url.scheme not in (*flag.schemes, *flag.insecure_schemes):
        return None
    return raw


def parse_value(flag: Flag, raw: str) -> Value | None:  # noqa: PLR0911 - one arm per type
    """The typed value of a non-empty raw string, or None for type_error."""
    if has_bad_char(raw):
        return None
    match flag.type:
        case FlagType.BOOL:
            return {"true": True, "false": False}.get(raw)
        case FlagType.INT:
            return _int(raw, flag, -MAX_SAFE_INT, MAX_SAFE_INT)
        case FlagType.DURATION_MS:
            return _int(raw, flag, 0, MAX_DURATION_MS)
        case FlagType.ENUM:
            return raw if raw in flag.values else None
        case FlagType.URL:
            return _url(raw, flag)
        case FlagType.PATH:
            return raw if raw.startswith("/") else None
        case FlagType.LIST:
            return _list(raw, flag)
        case FlagType.STRING:
            return _string(raw, flag)
