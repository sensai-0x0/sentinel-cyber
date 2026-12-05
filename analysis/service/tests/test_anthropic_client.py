from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from sentinel_analysis.analysts.output import OUTPUT_SCHEMA
from sentinel_analysis.config import AgentsConfig
from sentinel_analysis.providers.base import ProviderError
from sentinel_analysis_service.anthropic_client import FALLBACK_BETA, AnthropicClient
from sentinel_analysis_service.llm_settings import LlmSettings


class _Messages:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.kwargs: dict[str, Any] = {}

    async def create(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        return self.response


def _client(
    config: AgentsConfig, stop_reason: str = "end_turn"
) -> tuple[AnthropicClient, _Messages]:
    response = SimpleNamespace(
        stop_reason=stop_reason,
        content=[SimpleNamespace(type="thinking"), SimpleNamespace(type="text", text='{"a":1}')],
        usage=SimpleNamespace(input_tokens=120, output_tokens=30),
        model=config.model.id,
    )
    messages = _Messages(response)
    sdk = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    return AnthropicClient(config.model, sdk), messages  # type: ignore[arg-type]


def _complete(client: AnthropicClient) -> Any:
    return asyncio.run(
        client.complete(system="s", user="u", max_tokens=99_999, schema=OUTPUT_SCHEMA)
    )


def test_request_shape(config: AgentsConfig) -> None:
    client, messages = _client(config)
    completion = _complete(client)
    assert completion.text == '{"a":1}'
    assert (completion.input_tokens, completion.output_tokens) == (120, 30)
    kwargs = messages.kwargs
    assert kwargs["model"] == config.model.id
    assert kwargs["max_tokens"] == config.model.max_tokens, "capped by configuration"
    assert kwargs["output_config"] == {
        "effort": config.model.effort,
        "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA},
    }
    assert kwargs["betas"] == [FALLBACK_BETA]
    assert kwargs["fallbacks"] == [{"model": m} for m in config.model.fallbacks]
    assert "tools" not in kwargs
    assert "temperature" not in kwargs


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_refusal_and_truncation_raise(config: AgentsConfig, stop: str) -> None:
    client, _ = _client(config, stop)
    with pytest.raises(ProviderError) as caught:
        _complete(client)
    assert caught.value.code == stop


def test_missing_key_names_the_variables_only(
    config: AgentsConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SENTINEL_LLM_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_LLM_API_KEY_FILE", raising=False)
    with pytest.raises(ProviderError, match="SENTINEL_LLM_API_KEY or SENTINEL_LLM_API_KEY_FILE"):
        AnthropicClient.from_config(config.model)


def test_key_and_proxy_are_passed_explicitly(config: AgentsConfig) -> None:
    settings = LlmSettings.model_validate(
        {
            "SENTINEL_LLM_API_KEY": "placeholder",
            "SENTINEL_LLM_PROXY_URL": "http://egress-proxy:3128",
        }
    )
    assert settings.key().get_secret_value() == "placeholder"
    client = AnthropicClient.from_config(config.model, settings)
    assert client.model_id == config.model.id


def test_unregistered_credentials_name_is_refused(config: AgentsConfig) -> None:
    other = config.model.model_copy(update={"credentials_env": "ANTHROPIC_API_KEY"})
    with pytest.raises(ProviderError, match="credentials_unregistered"):
        AnthropicClient.from_config(other)


def test_no_pinned_fallbacks_means_no_fallback_parameters(config: AgentsConfig) -> None:
    unpinned = config.model_copy(
        update={"model": config.model.model_copy(update={"fallbacks": ()})}
    )
    client, messages = _client(unpinned)
    _complete(client)
    assert "fallbacks" not in messages.kwargs
    assert "betas" not in messages.kwargs
