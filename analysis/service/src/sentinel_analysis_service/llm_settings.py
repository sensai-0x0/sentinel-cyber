"""The provider's runtime settings: the registered ``SENTINEL_LLM_*`` flags (ADR 0015).

* ``SENTINEL_LLM_API_KEY`` or ``SENTINEL_LLM_API_KEY_FILE`` (exactly one): the provider key, a
  secret, never logged. The SDK's own ``ANTHROPIC_API_KEY`` is an unregistered ambient variable and
  is never read: the key is passed to the client explicitly.
* ``SENTINEL_LLM_PROXY_URL``: the egress allow-list proxy, passed to the HTTP client explicitly
  (ambient ``HTTPS_PROXY`` is refused outside dev).
"""

from __future__ import annotations

from pathlib import Path
from typing import Final, Self

from pydantic import AliasChoices, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

API_KEY: Final = "SENTINEL_LLM_API_KEY"
API_KEY_FILE: Final = "SENTINEL_LLM_API_KEY_FILE"
PROXY_URL: Final = "SENTINEL_LLM_PROXY_URL"
MAX_SECRET_FILE_BYTES: Final = 4096


# Module-level fields: each names its variable in full (the flags gate) and keeps mypy's
# pydantic plugin from treating the aliases as dynamic.
_API_KEY = Field(default=None, validation_alias=AliasChoices(API_KEY))
_API_KEY_FILE = Field(default=None, validation_alias=AliasChoices(API_KEY_FILE))
_PROXY_URL = Field(default=None, validation_alias=AliasChoices(PROXY_URL))


class LlmSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", frozen=True)

    api_key: SecretStr | None = _API_KEY
    api_key_file: Path | None = _API_KEY_FILE
    proxy_url: str | None = _PROXY_URL

    @model_validator(mode="after")
    def _one_key(self) -> Self:
        if (self.api_key is None) == (self.api_key_file is None):
            raise ValueError(f"set exactly one of {API_KEY} or {API_KEY_FILE}")
        return self

    def key(self) -> SecretStr:
        if self.api_key is not None:
            return self.api_key
        assert self.api_key_file is not None  # noqa: S101 - the validator guarantees one
        try:
            if self.api_key_file.stat().st_size > MAX_SECRET_FILE_BYTES:
                raise ValueError(f"{API_KEY_FILE} is larger than {MAX_SECRET_FILE_BYTES} bytes")
            return SecretStr(self.api_key_file.read_text(encoding="utf-8").strip())
        except OSError:
            raise ValueError(f"{API_KEY_FILE} cannot be read") from None
