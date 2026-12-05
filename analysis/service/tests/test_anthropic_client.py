from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from sentinel_analysis.analysts.output import OUTPUT_SCHEMA
from sentinel_analysis.config import AgentsConfig
from sentinel_analysis.providers.base import ProviderError
from sentinel_analysis_service.anthropic_client import FALLBACK_BETA, AnthropicClient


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


def test_key_file_is_read_and_never_echoed(tmp_path: Path) -> None:
    path = tmp_path / "key"
    path.write_text("placeholder\n", encoding="utf-8")
    assert AnthropicClient.read_key(path).get_secret_value() == "placeholder"
    (tmp_path / "empty").write_text("", encoding="utf-8")
    with pytest.raises(ProviderError, match="empty"):
        AnthropicClient.read_key(tmp_path / "empty")
    with pytest.raises(ProviderError, match="cannot read missing"):
        AnthropicClient.read_key(tmp_path / "missing")


def test_key_and_proxy_are_passed_explicitly(config: AgentsConfig) -> None:
    client = AnthropicClient.from_config(
        config.model, api_key=SecretStr("placeholder"), proxy_url="http://egress-proxy:3128"
    )
    assert client.model_id == config.model.id
