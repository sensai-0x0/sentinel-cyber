from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_amqp.connection import parameters
from sentinel_amqp.settings import AmqpSettings

BASE = {"RABBITMQ_USERNAME": "analysis"}
PLACEHOLDER = "placeholder"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "RABBITMQ_HOST",
        "RABBITMQ_PORT",
        "RABBITMQ_USERNAME",
        "RABBITMQ_PASSWORD",
        "RABBITMQ_PASSWORD_FILE",
        "RABBITMQ_USE_TLS",
        "RABBITMQ_CA_CERT",
        "SENTINEL_DEV_INSECURE_TLS",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in BASE.items():
        monkeypatch.setenv(name, value)


def test_tls_by_default_and_the_password_stays_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RABBITMQ_HOST", "broker.example")
    monkeypatch.setenv("RABBITMQ_PASSWORD", PLACEHOLDER)
    settings = AmqpSettings()
    assert settings.use_tls
    assert settings.port == 5671
    assert PLACEHOLDER not in repr(settings)
    params = parameters(settings)
    assert params.virtual_host == "sentinel"
    assert params.ssl_options is not None


def test_password_from_a_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = tmp_path / "pw"
    secret.write_text(PLACEHOLDER + "\n", encoding="utf-8")
    monkeypatch.setenv("RABBITMQ_PASSWORD_FILE", str(secret))
    assert AmqpSettings().secret().get_secret_value() == PLACEHOLDER


def test_both_or_neither_password_form_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        AmqpSettings()
    monkeypatch.setenv("RABBITMQ_PASSWORD", PLACEHOLDER)
    monkeypatch.setenv("RABBITMQ_PASSWORD_FILE", str(tmp_path / "pw"))
    with pytest.raises(ValidationError, match="exactly one"):
        AmqpSettings()


def test_plain_amqp_needs_the_dev_flag_and_a_local_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RABBITMQ_PASSWORD", PLACEHOLDER)
    monkeypatch.setenv("RABBITMQ_USE_TLS", "false")
    monkeypatch.setenv("RABBITMQ_HOST", "127.0.0.1")
    with pytest.raises(ValidationError, match="SENTINEL_DEV_INSECURE_TLS"):
        AmqpSettings()
    monkeypatch.setenv("SENTINEL_DEV_INSECURE_TLS", "true")
    assert parameters(AmqpSettings()).ssl_options is None
    monkeypatch.setenv("RABBITMQ_HOST", "rabbitmq")
    assert not AmqpSettings().use_tls
    monkeypatch.setenv("RABBITMQ_HOST", "broker.example")
    with pytest.raises(ValidationError, match="loopback or single-label"):
        AmqpSettings()


def test_unreadable_password_file_names_the_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RABBITMQ_PASSWORD_FILE", str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="RABBITMQ_PASSWORD_FILE cannot be read"):
        AmqpSettings().secret()
