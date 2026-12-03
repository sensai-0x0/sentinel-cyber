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
