from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest

from sentinel_analysis.config import AgentsConfig, ConfigError, parse_config


def test_the_repository_config_is_valid(repo_config: Callable[..., AgentsConfig]) -> None:
    config = repo_config()
    assert list(config.analysts) == ["hypothesis", "attribution", "hunt-planner", "narrator"]
    assert config.model.provider == "anthropic"
    assert config.invocation.analyst_timeout_secs <= config.invocation.timeout_secs


@pytest.mark.parametrize(
    ("mutate", "field"),
    [
        (lambda r: r["analysts"]["attribution"].update(tools=["opencti_read"]), "tools"),
        (lambda r: r["guardrails"].update(severity="any"), "severity"),
        (lambda r: r["invocation"]["run_when"].append({}), "run_when"),
        (
            lambda r: r["invocation"]["run_when"].append(
                {"severity_at_least": "high", "findings_at_least": 2}
            ),
            "run_when",
        ),
        (lambda r: r["model"].update(credentials_env="sk-ant-not-a-name"), "credentials_env"),
        (lambda r: r["invocation"].update(analyst_timeout_secs=500, timeout_secs=10), None),
    ],
)
def test_bad_config_fails_fast_naming_the_field(
    raw_config: dict[str, Any], mutate: Callable[[dict[str, Any]], None], field: str | None
) -> None:
    raw = copy.deepcopy(raw_config)
    mutate(raw)
    with pytest.raises(ConfigError) as caught:
        parse_config(raw)
    message = str(caught.value)
    assert "sk-ant" not in message, "values are never echoed"
    if field is not None:
        assert field in message
