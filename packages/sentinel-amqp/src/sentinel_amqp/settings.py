"""Broker connection settings: the registered ``RABBITMQ_*`` flags (ADR 0015, ``flags.json``).

Every field names its variable in full (``validation_alias``), as the flags gate requires, and
reads only active registry entries. The virtual host is not configurable: it is the topology's
(``sentinel``). Interim: plan 0008 C11 registers ``sentinel-analysis`` (and the harness) as owners
of these entries, with the shared parity vectors, and moves this class onto
``sentinel_config.build_settings``, which adds the environment profile checks.

* ``RABBITMQ_PASSWORD`` or ``RABBITMQ_PASSWORD_FILE`` (exactly one): a secret, never logged.
* TLS (AMQPS) is the default, with the system trust store. Plain AMQP
  (``RABBITMQ_USE_TLS=false``) needs the dev-only ``SENTINEL_DEV_INSECURE_TLS=true`` **and** a
  loopback address or a single-label host name (a service on a local Docker network), so the
  hatch cannot send credentials in clear to a remote broker.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Final, Self

from pydantic import AliasChoices, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

HOST: Final = "RABBITMQ_HOST"
PORT: Final = "RABBITMQ_PORT"
USERNAME: Final = "RABBITMQ_USERNAME"
PASSWORD: Final = "RABBITMQ_PASSWORD"  # noqa: S105 - a variable name, not a password
PASSWORD_FILE: Final = "RABBITMQ_PASSWORD_FILE"  # noqa: S105 - a variable name
USE_TLS: Final = "RABBITMQ_USE_TLS"
DEV_INSECURE_TLS: Final = "SENTINEL_DEV_INSECURE_TLS"

MIB: Final = 1024 * 1024
DEFAULT_MAX_MESSAGE_BYTES: Final = 8 * MIB
"""The connector's admission limit; nothing larger is worth carrying."""
MAX_SECRET_FILE_BYTES: Final = 4096


# Module-level fields: each names its variable in full (the flags gate) and keeps mypy's
# pydantic plugin from treating the aliases as dynamic.
_HOST = Field(default="localhost", min_length=1, validation_alias=AliasChoices(HOST))
_PORT = Field(default=5671, gt=0, le=65535, validation_alias=AliasChoices(PORT))
_USERNAME = Field(min_length=1, validation_alias=AliasChoices(USERNAME))
_PASSWORD = Field(default=None, validation_alias=AliasChoices(PASSWORD))
_PASSWORD_FILE = Field(default=None, validation_alias=AliasChoices(PASSWORD_FILE))
_USE_TLS = Field(default=True, validation_alias=AliasChoices(USE_TLS))
_DEV_INSECURE_TLS = Field(default=False, validation_alias=AliasChoices(DEV_INSECURE_TLS))


class AmqpSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", frozen=True)

    host: str = _HOST
    port: int = _PORT
    username: str = _USERNAME
    password: SecretStr | None = _PASSWORD
    password_file: Path | None = _PASSWORD_FILE
    use_tls: bool = _USE_TLS
    dev_insecure_tls: bool = _DEV_INSECURE_TLS

    @model_validator(mode="after")
    def _secure(self) -> Self:
        if (self.password is None) == (self.password_file is None):
            raise ValueError(f"set exactly one of {PASSWORD} or {PASSWORD_FILE}")
        if not self.use_tls:
            if not self.dev_insecure_tls:
                raise ValueError(f"{USE_TLS}=false requires {DEV_INSECURE_TLS}=true (dev only)")
            if not _local(self.host):
                raise ValueError(
                    f"{USE_TLS}=false is allowed only to a loopback or single-label {HOST}"
                )
        return self

    def secret(self) -> SecretStr:
        """The password, from the variable or the file (whitespace-trimmed; never logged)."""
        if self.password is not None:
            return self.password
        assert self.password_file is not None  # noqa: S101 - the validator guarantees one
        try:
            if self.password_file.stat().st_size > MAX_SECRET_FILE_BYTES:
                raise ValueError(f"{PASSWORD_FILE} is larger than {MAX_SECRET_FILE_BYTES} bytes")
            return SecretStr(self.password_file.read_text(encoding="utf-8").strip())
        except OSError:
            raise ValueError(f"{PASSWORD_FILE} cannot be read") from None


def _local(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost" or "." not in host
