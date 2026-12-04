"""Findings: the closed set of codes (ADR 0015 §9), their order (§6.3 step 5) and line (§1).

A finding names variables, never values. Its printed line escapes any character in a name that
is not printable ASCII, because a variable name is as attacker-reachable as its value.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum, auto
from typing import Final

from sentinel_config._names import ENV_FLAG

EXIT_OK: Final = 0
EXIT_CONFIG: Final = 78  # EX_CONFIG


class Level(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class Code(StrEnum):
    """22 error codes and 4 warning-only codes; §2 says which errors are warnings where.

    `auto()` on a StrEnum is the member name in lower case, which is each code.
    """

    INVALID_ENV = auto()
    DUPLICATE_ENV = auto()
    SNAPSHOT_INCOMPLETE = auto()
    UNREGISTERED = auto()
    UNKNOWN_PREFIXED = auto()
    AMBIENT_FORBIDDEN = auto()
    FORBIDDEN_IN_ENV = auto()
    TYPE_ERROR = auto()
    FORBIDDEN_VALUE = auto()
    REQUIRED_MISSING = auto()
    REQUIRES_UNMET = auto()
    URL_UNSAFE = auto()
    RESTRICTED_PATH = auto()
    CA_FILE_UNSAFE = auto()
    SECRET_BOTH_SOURCES = auto()
    SECRET_PLAIN_IN_PROD = auto()
    SECRET_FILE_UNSAFE = auto()
    FOREIGN_SECRET = auto()
    DEPRECATED_NAME = auto()
    DEPRECATED_CONFLICT = auto()
    LOG_LEVEL_REFUSED = auto()
    SYNTHETIC_HOST_UNLISTED = auto()
    ENV_DEFAULTED = auto()
    INSECURE_DEV_TRANSPORT = auto()
    LOG_LEVEL_DEBUG = auto()
    DEPRECATED_ALIAS = auto()


WARNING_ONLY: Final = frozenset(
    {Code.ENV_DEFAULTED, Code.INSECURE_DEV_TRANSPORT, Code.LOG_LEVEL_DEBUG, Code.DEPRECATED_ALIAS}
)

# The rule each code enforces, as printed after the names. None holds a value.
RULES: Final[dict[Code, str]] = {
    Code.INVALID_ENV: "must be exactly dev, test or prod; evaluated as prod",
    Code.DUPLICATE_ENV: "is present more than once in the environment block",
    Code.SNAPSHOT_INCOMPLETE: "the raw environment block could not be read, so duplicates are"
    " not detected",
    Code.UNREGISTERED: "is not a registered flag of this service",
    Code.UNKNOWN_PREFIXED: "has a registered prefix but is not a registered flag (names are"
    " case-sensitive)",
    Code.AMBIENT_FORBIDDEN: "is read by third-party code behind Sentinel's back; unset it",
    Code.FORBIDDEN_IN_ENV: "may not be set in this environment",
    Code.TYPE_ERROR: "does not parse as its registered type",
    Code.FORBIDDEN_VALUE: "is not an allowed value in this environment",
    Code.REQUIRED_MISSING: "is required and unset",
    Code.REQUIRES_UNMET: "is enabled, but a flag it requires is unset or has a refused value",
    Code.URL_UNSAFE: "URL scheme, host, userinfo, query or fragment is not allowed here",
    Code.RESTRICTED_PATH: "resolves under restricted_ground_truth",
    Code.CA_FILE_UNSAFE: "must name a regular file that is not group- or world-writable",
    Code.SECRET_BOTH_SOURCES: "is given both as a value and as <NAME>_FILE",
    Code.SECRET_PLAIN_IN_PROD: "is a secret: prod accepts it only as <NAME>_FILE",
    Code.SECRET_FILE_UNSAFE: "<NAME>_FILE must be an absolute path to a regular file of at most"
    " 64 KiB of UTF-8 without control characters, not empty; in test and prod not world-"
    "accessible, not group-writable, owned by root or the effective uid",
    Code.FOREIGN_SECRET: "is another service's secret",
    Code.DEPRECATED_NAME: "is deprecated; set its replacement instead",
    Code.DEPRECATED_CONFLICT: "is deprecated and set with a value different from its replacement",
    Code.LOG_LEVEL_REFUSED: "enables trace, which prod refuses",
    Code.SYNTHETIC_HOST_UNLISTED: "the host of the related URL is not a listed test OpenCTI host",
    Code.ENV_DEFAULTED: "is unset or empty, so the environment is prod",
    Code.INSECURE_DEV_TRANSPORT: "allows plain transport and unverified TLS (dev only)",
    Code.LOG_LEVEL_DEBUG: "enables debug in prod",
    Code.DEPRECATED_ALIAS: "is deprecated and set beside its replacement with the same value",
}


def _escape(name: str) -> str:
    """Printable ASCII as is; anything else as an escape, so a name cannot forge a line."""
    return "".join(c if " " <= c <= "~" else f"\\u{{{ord(c):x}}}" for c in name)


@dataclass(frozen=True, slots=True)
class Finding:
    """One finding. `name` and `related` are variable names; no field ever holds a value."""

    level: Level
    code: Code
    name: str
    related: str | None = None

    def sort_key(self) -> tuple[str, str, str, str]:
        """§6.3 step 5: (level, code, name, related), a missing related first."""
        return (self.level.value, self.code.value, self.name, self.related or "")

    def as_tuple(self) -> tuple[str, str, str, str | None]:
        """The vector form [level, code, name, related]."""
        return (self.level.value, self.code.value, self.name, self.related)

    def line(self, environment: str) -> str:
        """`config <level> [<code>] <NAME>[ -> <RELATED>]: <rule> (<switch>=<env>)`.

        `<env>` is the environment the snapshot was evaluated as, never the raw switch value.
        """
        names = _escape(self.name)
        if self.related is not None:
            names += f" -> {_escape(self.related)}"
        rule = RULES[self.code]
        return f"config {self.level} [{self.code}] {names}: {rule} ({ENV_FLAG}={environment})"

    def __str__(self) -> str:
        return " ".join(str(part) for part in self.as_tuple())


def sort_findings(findings: set[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(findings, key=Finding.sort_key))
