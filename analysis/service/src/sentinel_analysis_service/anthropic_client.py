"""The configured provider: Claude through the Anthropic SDK (``analysis/config/agents.yaml``).

* The model ID, effort and token cap come from configuration. The API key and the egress proxy are
  passed in explicitly (today from ``--api-key-file`` and ``--proxy-url``; plan 0008 C11 moves them
  onto registered flags read through ``sentinel-config``). The SDK never reads its own
  environment variables. The key is never logged.
* The response is constrained to the analyst output schema (structured outputs), so the text is
  JSON. The code still validates it: a schema is a request, not a guarantee of meaning.
* Server-side refusal fallbacks run only to the models pinned in ``model.fallbacks`` (none by
  default): a declined request is re-run on one of them inside the same call. The analyst credits
  the model that answered and refuses any other. If the whole chain refuses, the call fails and
  the analyst fails open.
* Egress goes through the given proxy (the analysis network's allow-list proxy, ADR 0005), set on
  the HTTP client explicitly; ambient proxy variables are not trusted.
* Errors become :class:`~sentinel_analysis.providers.base.ProviderError` with a fixed code (HTTP
  status class or error kind), never the response body.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import anthropic
from pydantic import SecretStr

from sentinel_analysis.providers.base import Completion, ProviderError

if TYPE_CHECKING:
    from sentinel_analysis.config import ModelConfig

FALLBACK_BETA: Final = "server-side-fallback-2026-07-01"
REQUEST_TIMEOUT_SECS: Final = 120.0
MAX_RETRIES: Final = 2
MAX_KEY_FILE_BYTES: Final = 4096


class AnthropicClient:
    def __init__(self, config: ModelConfig, client: anthropic.AsyncAnthropic) -> None:
        self._config = config
        self._client = client

    @classmethod
    def from_config(
        cls, config: ModelConfig, *, api_key: SecretStr, proxy_url: str | None = None
    ) -> AnthropicClient:
        http_client = anthropic.DefaultAsyncHttpxClient(proxy=proxy_url, trust_env=False)
        client = anthropic.AsyncAnthropic(
            api_key=api_key.get_secret_value(),
            timeout=REQUEST_TIMEOUT_SECS,
            max_retries=MAX_RETRIES,
            http_client=http_client,
        )
        return cls(config, client)

    @staticmethod
    def read_key(path: Path) -> SecretStr:
        """The key from a file (trimmed). Raises ProviderError naming the file, never the key."""
        try:
            if path.stat().st_size > MAX_KEY_FILE_BYTES:
                raise ProviderError("credentials_invalid", f"{path.name} is too large")
            key = path.read_text(encoding="utf-8").strip()
        except OSError:
            raise ProviderError("credentials_missing", f"cannot read {path.name}") from None
        if not key:
            raise ProviderError("credentials_missing", f"{path.name} is empty")
        return SecretStr(key)

    @property
    def model_id(self) -> str:
        return self._config.id

    async def complete(
        self, *, system: str, user: str, max_tokens: int, schema: dict[str, Any]
    ) -> Completion:
        fallback: dict[str, Any] = {}
        if self._config.fallbacks:
            fallback = {
                "betas": [FALLBACK_BETA],
                "fallbacks": [{"model": model} for model in self._config.fallbacks],
            }
        try:
            response = await self._client.beta.messages.create(
                model=self._config.id,
                max_tokens=min(max_tokens, self._config.max_tokens),
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": self._config.effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
                **fallback,
            )
        except anthropic.RateLimitError:
            raise ProviderError("rate_limited") from None
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"http_{exc.status_code}") from None
        except anthropic.APIConnectionError:
            raise ProviderError("connection") from None
        if response.stop_reason in {"refusal", "max_tokens"}:
            raise ProviderError(str(response.stop_reason))
        text = "".join(block.text for block in response.content if block.type == "text")
        return Completion(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            model=response.model,
            stop_reason=str(response.stop_reason),
        )
