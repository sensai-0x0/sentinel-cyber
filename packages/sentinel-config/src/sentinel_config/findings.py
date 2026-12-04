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

# The rule each code enforces, as printed after the names; the same words as
# crates/sentinel-config (finding.rs), so both libraries print the same line. None holds a value.
RULES: Final[dict[Code, str]] = {
    Code.INVALID_ENV: "the environment is not exactly dev, test or prod, so prod rules apply",
    Code.DUPLICATE_ENV: "the name is present more than once in the environment block",
    Code.SNAPSHOT_INCOMPLETE: (
        "the raw environment block could not be read, so duplicates cannot be detected"
    ),
    Code.UNREGISTERED: "the service asks for a name the registry does not give it",
    Code.UNKNOWN_PREFIXED: "an unregistered name with a registered prefix, in any casing",
    Code.AMBIENT_FORBIDDEN: (
        "an ambient variable on the denylist, which third-party code reads by itself"
    ),
    Code.FORBIDDEN_IN_ENV: "set, but forbidden in this environment",
    Code.TYPE_ERROR: "not parseable as the flag's type",
    Code.FORBIDDEN_VALUE: "a value outside this environment's allowed values",
    Code.REQUIRED_MISSING: "required, but unset",
    Code.REQUIRES_UNMET: "a prerequisite of this flag is not met",
    Code.URL_UNSAFE: (
        "an unsafe URL: a plain scheme without the dev flag, userinfo, a"
        " query, a fragment or an unlisted proxy host"
    ),
    Code.RESTRICTED_PATH: "the path resolves under restricted_ground_truth",
    Code.CA_FILE_UNSAFE: "the CA path is not a regular file, or is group- or world-writable",
    Code.SECRET_BOTH_SOURCES: "the secret is given both as a value and as a file",
    Code.SECRET_PLAIN_IN_PROD: "prod accepts a secret only from a file",
    Code.SECRET_FILE_UNSAFE: "the secret file is not a safe regular file with valid content",
    Code.FOREIGN_SECRET: "another service's secret is present",
    Code.DEPRECATED_NAME: "a deprecated name: set its replacement instead",
    Code.DEPRECATED_CONFLICT: "a deprecated name and its replacement have different values",
    Code.LOG_LEVEL_REFUSED: "trace logging is refused in prod",
    Code.SYNTHETIC_HOST_UNLISTED: "the OpenCTI host is not on the list of test hosts",
    Code.ENV_DEFAULTED: "unset or empty, so prod applies",
    Code.INSECURE_DEV_TRANSPORT: "dev-only insecure transport is on",
    Code.LOG_LEVEL_DEBUG: "debug logging in prod",
    Code.DEPRECATED_ALIAS: "a deprecated name set beside its replacement with the same value",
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
