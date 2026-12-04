"""Pydantic settings over the evaluated snapshot (ADR 0015 §9).

A service declares its settings as a `SentinelSettings` subclass whose every field names its
variable in full through `validation_alias`, and builds it with `build_settings`, which
evaluates the profile first and refuses to build on any error. The only source is the evaluated
snapshot: no environment, no dotenv, no secrets directory, no init arguments. Names match
case-sensitively, and a validation error never shows its input.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, ClassVar

from pydantic import ValidationError
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from sentinel_config.evaluate import Evaluation, evaluate
from sentinel_config.files import FileOpener
from sentinel_config.findings import Finding
from sentinel_config.snapshot import Snapshot

_CURRENT: ContextVar[Mapping[str, Any] | None] = ContextVar("sentinel_config_values", default=None)


class ConfigError(Exception):
    """The profile was refused. Holds the findings, which name variables and never values."""

    def __init__(self, evaluation: Evaluation) -> None:
        self.findings: tuple[Finding, ...] = evaluation.findings
        self.exit_code: int = evaluation.exit_code
        self.lines: tuple[str, ...] = evaluation.lines()
        super().__init__(
            f"configuration refused with {len(self.findings)} finding(s):\n" + "\n".join(self.lines)
        )


class SettingsValueError(ValueError):
    """A value passed the registry but not a settings field's own type.

    pydantic's `ValidationError` hides its input when rendered, but `errors()` still returns it;
    this keeps only each field's variable name and the error type, so nothing can log a value.
    """

    def __init__(self, problems: tuple[tuple[str, str], ...]) -> None:
        self.problems = problems
        super().__init__(
            "settings refused: " + "; ".join(f"{name}: {kind}" for name, kind in problems)
        )


def _problems(error: ValidationError) -> tuple[tuple[str, str], ...]:
    found = error.errors(include_url=False, include_context=False, include_input=False)
    return tuple((".".join(str(part) for part in e["loc"]), e["type"]) for e in found)


class SnapshotSettingsSource(PydanticBaseSettingsSource):
    """Values of the evaluation being built; anything else is not a source."""

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        values = _current()
        alias = _alias(field_name, field)
        return values.get(alias), alias, False

    def __call__(self) -> dict[str, Any]:
        values = _current()
        out: dict[str, Any] = {}
        for name, field in self.settings_cls.model_fields.items():
            alias = _alias(name, field)
            if alias in values:
                value = values[alias]
                out[alias] = list(value) if isinstance(value, tuple) else value
        return out


class SentinelSettings(BaseSettings):
    """Base of every service's settings. Build it with `build_settings`, never directly."""

    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        case_sensitive=True,
        hide_input_in_errors=True,
        extra="forbid",
        frozen=True,
        env_file=None,
        secrets_dir=None,
        validate_by_name=False,
        validate_by_alias=True,
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (SnapshotSettingsSource(settings_cls),)


def _alias(name: str, field: FieldInfo) -> str:
    alias = field.validation_alias
    if not isinstance(alias, str) or not alias:
        raise TypeError(
            f"field {name} must name its variable in full through a string validation_alias"
        )
    return alias


def _current() -> Mapping[str, Any]:
    values = _CURRENT.get()
    if values is None:
        raise RuntimeError("SentinelSettings are built only through sentinel_config.build_settings")
    return values


@contextmanager
def _building(values: Mapping[str, Any]) -> Iterator[None]:
    token = _CURRENT.set(values)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def aliases(settings_cls: type[SentinelSettings]) -> tuple[str, ...]:
    """Every field's variable name. Raises TypeError for a field that names none."""
    return tuple(_alias(n, f) for n, f in settings_cls.model_fields.items())


def build_settings[T: SentinelSettings](
    settings_cls: type[T],
    service: str,
    snapshot: Snapshot,
    opener: FileOpener,
    *,
    config_files: Mapping[str, bytes] | None = None,
) -> T:
    """Evaluate the profile with the fields' aliases as requests, then build the settings.

    Raises ConfigError (exit 78) on any error finding, TypeError for a field without a full
    alias, and SettingsValueError (names and error types only) when a value fails a field's own
    type.
    """
    requested = aliases(settings_cls)
    result = evaluate(service, snapshot, opener, requests=requested, config_files=config_files)
    if result.exit_code:
        raise ConfigError(result)
    try:
        with _building(result.values):
            return settings_cls()
    except ValidationError as error:
        problems = _problems(error)
    # Raised outside the handler, so neither __context__ nor __cause__ reaches pydantic's
    # error, whose errors() would still return the input.
    raise SettingsValueError(problems)
