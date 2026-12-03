"""Runtime configuration, read from the environment. Never hard-code secrets."""

from __future__ import annotations

from pydantic import HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class OpenCTISettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENCTI_", env_file=".env", extra="ignore")

    url: HttpUrl
    token: SecretStr
    ssl_verify: bool = True
    default_marking: str = "TLP:AMBER"
    # Synthetic (test-harness) data must never reach a production OpenCTI. Only a dedicated
    # test instance sets OPENCTI_ALLOW_SYNTHETIC=true.
    allow_synthetic: bool = False


class RabbitMQSettings(BaseSettings):
    """Connection to Sentinel's own vhost. Never reuse OpenCTI's internal credentials."""

    model_config = SettingsConfigDict(env_prefix="RABBITMQ_", env_file=".env", extra="ignore")

    host: str = "localhost"
    port: int = 5672
    username: str
    password: SecretStr
    use_tls: bool = False
