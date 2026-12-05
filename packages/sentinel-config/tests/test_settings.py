"""The pydantic-settings source (ADR 0015 §9): the evaluated snapshot is the only source."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import PydanticBaseSettingsSource

from sentinel_config import (
    ENV_FLAG,
    ConfigError,
    FileKind,
    MemoryFile,
    MemoryOpener,
    Owner,
    SentinelSettings,
    SettingsValueError,
    Snapshot,
    SnapshotSettingsSource,
    build_settings,
)
from sentinel_config.settings import _building

MARKER = "zq7mark"
PASSWORD_PATH = "/run/secrets/rabbitmq_password"  # noqa: S105 - a fixture path


class CtiSettings(SentinelSettings):
    url: str = Field(validation_alias="OPENCTI_URL")
    token: SecretStr = Field(validation_alias="OPENCTI_TOKEN")
    port: int = Field(validation_alias="RABBITMQ_PORT")
    verify: bool = Field(validation_alias="OPENCTI_SSL_VERIFY")
    password: SecretStr = Field(validation_alias="RABBITMQ_PASSWORD")
    username: str = Field(validation_alias="RABBITMQ_USERNAME")


class Narrow(SentinelSettings):
    """A field narrower than its registry entry, so pydantic itself refuses the value."""

    url: str = Field(validation_alias="OPENCTI_URL", pattern=r"^https://elsewhere\.example$")


class NoAlias(SentinelSettings):
    url: str


class ForeignAlias(SentinelSettings):
    exchange: str = Field(validation_alias="SENTINEL_EMITTER_EXCHANGE")


def _opener() -> MemoryOpener:
    data = b"opaque-password\n"
    return MemoryOpener(
        {PASSWORD_PATH: MemoryFile(kind=FileKind.REGULAR, mode=0o400, owner=Owner.ROOT, data=data)}
    )


def _snapshot(env: str, url: str = "https://opencti.example") -> Snapshot:
    return Snapshot(
        (
            (ENV_FLAG, env),
            ("OPENCTI_URL", url),
            ("OPENCTI_TOKEN", f"{MARKER}-token"),
            ("RABBITMQ_USERNAME", "sentinel-cti"),
            ("RABBITMQ_PASSWORD_FILE", PASSWORD_PATH),
        ),
        raw_block=True,
    )


def test_build_settings_gives_typed_values_and_secret_strs() -> None:
    settings = build_settings(CtiSettings, "sentinel-cti", _snapshot("dev"), _opener())
    assert settings.url == "https://opencti.example"
    assert settings.port == 5671
    assert settings.verify is True
    assert settings.username == "sentinel-cti"
    assert settings.token.get_secret_value() == f"{MARKER}-token"
    assert settings.password.get_secret_value() == "opaque-password"
    assert MARKER not in repr(settings)
    assert MARKER not in str(settings)


def test_build_settings_refuses_an_unsafe_profile_with_findings_and_no_values() -> None:
    with pytest.raises(ConfigError) as caught:
        build_settings(CtiSettings, "sentinel-cti", _snapshot("prod"), _opener())
    assert caught.value.exit_code == 78
    codes = [f.code for f in caught.value.findings]
    assert "secret_plain_in_prod" in codes
    assert MARKER not in str(caught.value)
    assert MARKER not in repr(caught.value)


def test_pydantic_validation_error_text_hides_the_input() -> None:
    values = {"OPENCTI_URL": f"https://{MARKER}.example"}
    with pytest.raises(ValidationError) as caught, _building(values):
        Narrow()
    assert MARKER not in str(caught.value)
    assert MARKER not in repr(caught.value)


def test_build_settings_keeps_only_names_and_error_types() -> None:
    url = f"https://{MARKER}.example"
    with pytest.raises(SettingsValueError) as caught:
        build_settings(Narrow, "sentinel-cti", _snapshot("dev", url), _opener())
    assert caught.value.problems == (("OPENCTI_URL", "string_pattern_mismatch"),)
    # Nothing links back to pydantic's error, whose errors() would return the input.
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    rendered = [str(caught.value), repr(caught.value), str(caught.value.args)]
    assert all(MARKER not in text for text in rendered)


def test_every_field_must_name_a_registered_variable_in_full() -> None:
    with pytest.raises(TypeError, match="validation_alias"):
        build_settings(NoAlias, "sentinel-cti", _snapshot("dev"), _opener())


def test_a_field_for_another_services_flag_is_unregistered() -> None:
    with pytest.raises(ConfigError) as caught:
        build_settings(ForeignAlias, "sentinel-cti", _snapshot("dev"), _opener())
    assert [f.as_tuple() for f in caught.value.findings] == [
        ("error", "unregistered", "SENTINEL_EMITTER_EXCHANGE", None)
    ]


def test_settings_cannot_be_built_outside_build_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Neither the process environment nor a .env file is a source.
    monkeypatch.setenv("OPENCTI_URL", "https://opencti.example")
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("OPENCTI_URL=https://opencti.example\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="build_settings"):
        Narrow()


def test_sources_are_only_the_snapshot() -> None:
    class Dummy(PydanticBaseSettingsSource):
        def get_field_value(self, field: object, field_name: str) -> tuple[None, str, bool]:
            return None, field_name, False

        def __call__(self) -> dict[str, object]:
            return {}

    dummy = Dummy(CtiSettings)
    sources = CtiSettings.settings_customise_sources(CtiSettings, dummy, dummy, dummy, dummy)
    assert len(sources) == 1
    assert isinstance(sources[0], SnapshotSettingsSource)


def test_model_config_is_strict() -> None:
    config = SentinelSettings.model_config
    assert config.get("case_sensitive") is True
    assert config.get("hide_input_in_errors") is True
    assert config.get("extra") == "forbid"
    assert config.get("frozen") is True
    assert config.get("env_file") is None
    assert config.get("secrets_dir") is None
