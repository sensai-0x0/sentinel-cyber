"""Runtime configuration, read from the environment. Never hard-code secrets."""

from __future__ import annotations

from typing import Final

from pydantic import Field, HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

MIB: Final = 1024 * 1024
DEFAULT_MAX_MESSAGE_BYTES: Final = 8 * MIB
"""The reference bundle (7 events) is ~66 KB; 8 MiB leaves room for ~800-event incidents."""
MAX_MESSAGE_BYTES_CEILING: Final = 128 * MIB
"""RabbitMQ's own hard limit on message size."""


class OpenCTISettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENCTI_", env_file=".env", extra="ignore")

    url: HttpUrl
    token: SecretStr
    ssl_verify: bool = True
    default_marking: str = "TLP:AMBER"
    # Synthetic (test-harness) data must never reach a production OpenCTI. Only a dedicated
    # test instance sets OPENCTI_ALLOW_SYNTHETIC=true.
    allow_synthetic: bool = False
    # Admission refuses larger messages before parsing them (OPENCTI_MAX_MESSAGE_BYTES).
    max_message_bytes: int = Field(
        default=DEFAULT_MAX_MESSAGE_BYTES, gt=0, le=MAX_MESSAGE_BYTES_CEILING
    )


class RabbitMQSettings(BaseSettings):
    """Connection to Sentinel's own vhost. Never reuse OpenCTI's internal credentials."""

    model_config = SettingsConfigDict(env_prefix="RABBITMQ_", env_file=".env", extra="ignore")

    host: str = "localhost"
    port: int = 5672
    username: str
    password: SecretStr
    use_tls: bool = False
