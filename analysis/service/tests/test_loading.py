from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_analysis.config import ConfigError
from sentinel_analysis_service.loading import REPO_PROMPTS, load_config, load_prompts


def test_repo_config_and_prompts_load() -> None:
    config = load_config()
    prompts = load_prompts(config)
    assert set(prompts) == set(config.analysts)
    assert all(prompts.values())


def test_a_config_path_can_be_given(tmp_path: Path) -> None:
    path = tmp_path / "agents.yaml"
    path.write_text("invocation: {}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"agents\.yaml: invalid at"):
        load_config(path)


def test_unreadable_config_names_the_file_only(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("a: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"broken.yaml: cannot read \(.*Error\)"):
        load_config(path)


def test_missing_prompt_fails_fast(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no prompt for analyst hypothesis"):
        load_prompts(load_config(), tmp_path)
    assert REPO_PROMPTS.name == "prompts"
