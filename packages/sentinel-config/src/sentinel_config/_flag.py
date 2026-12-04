"""One flag of the service (ADR 0015 §4, §6.3 step 3): the first failing step ends it.

1. set but forbidden in this environment: forbidden_in_env;
   a secret given both ways, or plainly in prod, or by a file that is refused;
2. not parseable as its type: type_error;
3. not in allowed_values: forbidden_value;
4. a type-specific check: url_unsafe, restricted_path, ca_file_unsafe, log_level_refused;
5. unset but required: required_missing;
6. otherwise unset: the default applies.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import SecretStr

from sentinel_config._inputs import Inputs
from sentinel_config._names import FILE_SUFFIX
from sentinel_config.files import FileOpener, PathCheck, lexically_restricted
from sentinel_config.findings import Code, Finding, Level
from sentinel_config.parsing import has_bad_char, parse_log_filter, parse_url, parse_value
from sentinel_config.registry import Check, Flag, FlagType, Registry, Value
from sentinel_config.secret_file import ca_file_safe, read_secret_file


@dataclass(frozen=True, slots=True)
class RawInput:
    """What the snapshot gives a flag: a value, a `<NAME>_FILE` path, or a duplicate."""

    plain: str | None = None
    file_path: str | None = None
    duplicated: bool = False

    @property
    def given(self) -> bool:
        return self.plain is not None or self.file_path is not None or self.duplicated

    def __repr__(self) -> str:
        return f"RawInput(given={self.given})"


def raw_input(flag: Flag, inputs: Inputs) -> RawInput:
    file_name = flag.name + FILE_SUFFIX
    duplicated = flag.name in inputs.duplicated or (flag.secret and file_name in inputs.duplicated)
    return RawInput(
        plain=inputs.value(flag.name),
        file_path=inputs.value(file_name) if flag.secret else None,
        duplicated=duplicated,
    )


@dataclass(frozen=True, slots=True)
class FlagState:
    """A flag after evaluation. `effective` is the value after defaults, None on error."""

    given: bool
    error: bool
    effective: Value | SecretStr | None
    source: str  # env, file or unset (secrets' summary form)
    file_ok: bool = False

    def __repr__(self) -> str:
        return f"FlagState(given={self.given}, error={self.error}, source={self.source})"


@dataclass(frozen=True, slots=True)
class Context:
    registry: Registry
    service: str
    env: str
    opener: FileOpener
    dev_insecure: bool  # SENTINEL_DEV_INSECURE_TLS is true and the environment is dev

    @property
    def strict(self) -> bool:
        """test follows prod (§2, Amendment 1 A1.2)."""
        return self.env != "dev"


class _Refused(Exception):  # noqa: N818 - control flow, never escapes this module
    def __init__(self, code: Code) -> None:
        self.code = code


def _source(raw: RawInput) -> str:
    if raw.file_path is not None:
        return "file"
    return "env" if raw.plain is not None else "unset"


def _checked(ctx: Context, path: str) -> PathCheck:
    """§3: restricted_path before any open; the identity seen is what the open must match."""
    checked = ctx.opener.inspect(path)
    if lexically_restricted(path) or checked.restricted:
        raise _Refused(Code.RESTRICTED_PATH)
    return checked


def _secret_text(flag: Flag, raw: RawInput, ctx: Context) -> str:
    """The secret's text from its one source, or _Refused (§4)."""
    if raw.plain is not None and raw.file_path is not None:
        raise _Refused(Code.SECRET_BOTH_SOURCES)
    if raw.plain is not None:
        if ctx.env == "prod":
            raise _Refused(Code.SECRET_PLAIN_IN_PROD)
        return raw.plain
    path = raw.file_path or ""
    if has_bad_char(path):
        raise _Refused(Code.TYPE_ERROR)
    checked = _checked(ctx, path)
    text = read_secret_file(ctx.opener, path, strict=ctx.strict, expected=checked.identity)
    if text is None:
        raise _Refused(Code.SECRET_FILE_UNSAFE)
    return text


def _url_check(flag: Flag, raw: str, ctx: Context) -> None:
    url = parse_url(raw)
    if url is None:  # parse_value already accepted it
        raise _Refused(Code.TYPE_ERROR)
    if url.scheme in flag.insecure_schemes and not ctx.dev_insecure:
        raise _Refused(Code.URL_UNSAFE)
    if not flag.secret and (url.has_userinfo or url.has_query or url.has_fragment):
        raise _Refused(Code.URL_UNSAFE)
    if flag.check is Check.EGRESS_PROXY and url.host not in ctx.registry.egress_proxy_hosts:
        raise _Refused(Code.URL_UNSAFE)


def _type_checks(flag: Flag, raw: str, ctx: Context) -> set[Finding]:
    """Step 4. Raises _Refused for an error; returns warnings that do not end the flag."""
    if flag.type is FlagType.URL:
        _url_check(flag, raw, ctx)
    elif flag.type is FlagType.PATH:
        checked = _checked(ctx, raw)
        if flag.check is Check.CA_FILE and not ca_file_safe(
            ctx.opener, raw, expected=checked.identity
        ):
            raise _Refused(Code.CA_FILE_UNSAFE)
    elif flag.check is Check.LOG_FILTER and ctx.env == "prod":
        levels = {level for _, level in parse_log_filter(raw) or ()}
        if "trace" in levels:
            raise _Refused(Code.LOG_LEVEL_REFUSED)
        if "debug" in levels:
            return {Finding(Level.WARNING, Code.LOG_LEVEL_DEBUG, flag.name)}
    return set()


def _same(a: Value, b: Value) -> bool:
    """Typed equality: true is not 1 (§6.2 allowed_values and not_values)."""
    return type(a) is type(b) and (
        sorted(a) == sorted(b) if isinstance(a, tuple) and isinstance(b, tuple) else a == b
    )


def contains(values: tuple[Value, ...], value: Value) -> bool:
    return any(_same(v, value) for v in values)


def _given(flag: Flag, raw: RawInput, ctx: Context) -> tuple[Value | SecretStr, set[Finding]]:
    """Steps 1 to 4 for a flag the snapshot sets; raises _Refused on the first failure."""
    rule = flag.rule(ctx.env)
    if rule.forbidden:
        raise _Refused(Code.FORBIDDEN_IN_ENV)
    text = _secret_text(flag, raw, ctx) if flag.secret else (raw.plain or "")
    value = parse_value(flag, text)
    if value is None:
        raise _Refused(Code.TYPE_ERROR)
    if rule.allowed_values is not None and not contains(rule.allowed_values, value):
        raise _Refused(Code.FORBIDDEN_VALUE)
    warnings = _type_checks(flag, text, ctx)
    return (SecretStr(text) if flag.secret else value), warnings


def evaluate_flag(flag: Flag, raw: RawInput, ctx: Context) -> tuple[FlagState, set[Finding]]:
    source = _source(raw) if flag.secret else ("env" if raw.given else "unset")
    if raw.duplicated:  # duplicate_env is already reported; the flag ends there
        return FlagState(given=True, error=True, effective=None, source=source), set()
    if raw.given:
        try:
            effective, warnings = _given(flag, raw, ctx)
        except _Refused as refused:
            finding = Finding(Level.ERROR, refused.code, flag.name)
            return FlagState(True, True, None, source), {finding}
        file_ok = flag.secret and raw.file_path is not None
        return FlagState(True, False, effective, source, file_ok), warnings
    rule = flag.rule(ctx.env)
    if rule.required:
        finding = Finding(Level.ERROR, Code.REQUIRED_MISSING, flag.name)
        return FlagState(False, True, None, source), {finding}
    return FlagState(False, False, rule.default, source), set()
