"""Runtime configuration, read from the environment. Never hard-code secrets.

Transport security is on by default and cannot be turned off by one setting alone. Disabling
OpenCTI certificate verification, using plain-HTTP OpenCTI or plain AMQP is refused unless the
dev-only flag :data:`DEV_INSECURE_TLS_ENV` is also ``true`` (``security.md``: TLS verification
stays on; insecure transport only behind an explicit dev-only flag that is off by default).
"""

from __future__ import annotations

from typing import Final, Self

from pydantic import AliasChoices, Field, HttpUrl, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel_udm.primitives import Tlp

MIB: Final = 1024 * 1024
DEFAULT_MAX_MESSAGE_BYTES: Final = 8 * MIB
"""The reference bundle (7 events) is ~66 KB; 8 MiB leaves room for ~800-event incidents."""
MAX_MESSAGE_BYTES_CEILING: Final = 128 * MIB
"""RabbitMQ's own hard limit on message size."""

DEV_INSECURE_TLS_ENV: Final = "SENTINEL_DEV_INSECURE_TLS"
"""Dev-only escape hatch for insecure transport. Never set it in a deployment."""

_DEV_FLAG = Field(
    default=False,
    validation_alias=AliasChoices(DEV_INSECURE_TLS_ENV),
    description="Dev only: permit insecure transport. Off by default.",
)


def _insecure_refused(what: str) -> ValueError:
    return ValueError(f"{what} requires {DEV_INSECURE_TLS_ENV}=true (dev only)")


class OpenCTISettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENCTI_", env_file=".env", extra="ignore")

    url: HttpUrl
    token: SecretStr
    ssl_verify: bool = True
    default_marking: Tlp = "TLP:AMBER"
    # Synthetic (test-harness) data must never reach a production OpenCTI. Only a dedicated
    # test instance sets OPENCTI_ALLOW_SYNTHETIC=true.
    allow_synthetic: bool = False
    # Admission refuses larger messages before parsing them (OPENCTI_MAX_MESSAGE_BYTES).
    max_message_bytes: int = Field(
        default=DEFAULT_MAX_MESSAGE_BYTES, gt=0, le=MAX_MESSAGE_BYTES_CEILING
    )
    dev_insecure_tls: bool = _DEV_FLAG

    @model_validator(mode="after")
    def _transport_is_secure(self) -> Self:
        if self.dev_insecure_tls:
            return self
        if not self.ssl_verify:
            raise _insecure_refused("OPENCTI_SSL_VERIFY=false")
        if self.url.scheme != "https":
            raise _insecure_refused("a non-https OPENCTI_URL")
        return self


class RabbitMQSettings(BaseSettings):
    """Connection to Sentinel's own vhost. Never reuse OpenCTI's internal credentials."""

    model_config = SettingsConfigDict(env_prefix="RABBITMQ_", env_file=".env", extra="ignore")

    host: str = "localhost"
    port: int = Field(default=5671, gt=0, le=65535)  # AMQPS; plain AMQP (5672) is dev only
    username: str
    password: SecretStr
    use_tls: bool = True
    dev_insecure_tls: bool = _DEV_FLAG

    @model_validator(mode="after")
    def _transport_is_secure(self) -> Self:
        if not (self.use_tls or self.dev_insecure_tls):
            raise _insecure_refused("RABBITMQ_USE_TLS=false")
        return self
