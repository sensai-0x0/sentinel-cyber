"""Shared fixtures. Example files are hostile data: parse them, never run them."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from sentinel_analysis.config import AgentsConfig, parse_config
from sentinel_udm import AnalysisNote, IncidentBundle

REPO = Path(__file__).resolve().parents[3]
BUNDLE_EXAMPLE = REPO / "schemas" / "udm" / "v2" / "examples" / "incident-bundle.json"


@pytest.fixture
def bundle_raw() -> dict[str, Any]:
    """The reference bundle without its analysis note, as a fresh mutable dict."""
    data: dict[str, Any] = json.loads(BUNDLE_EXAMPLE.read_text(encoding="utf-8"))
    data.pop("analysis")
    return data


@pytest.fixture
def note_raw() -> dict[str, Any]:
    """The reference bundle's analysis note (proposes Critical, cites three members)."""
    data: dict[str, Any] = json.loads(BUNDLE_EXAMPLE.read_text(encoding="utf-8"))
    note: dict[str, Any] = data["analysis"][0]
    return note


@pytest.fixture
def bundle(bundle_raw: dict[str, Any]) -> IncidentBundle:
    return IncidentBundle.model_validate(bundle_raw)


@pytest.fixture
def note(note_raw: dict[str, Any]) -> AnalysisNote:
    return AnalysisNote.model_validate(note_raw)


# ------------------------------------------------- the network core: repo config and prompts
CONFIG = REPO / "analysis" / "config" / "agents.yaml"
PROMPTS = REPO / "analysis" / "config" / "prompts"


@pytest.fixture
def raw_config() -> dict[str, Any]:
    """``analysis/config/agents.yaml`` as a fresh tree (read as test data; the core does no I/O)."""
    data: dict[str, Any] = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    return data


@pytest.fixture
def repo_config(raw_config: dict[str, Any]) -> Callable[..., AgentsConfig]:
    """``repo_config(**invocation_overrides)``: the repository config, validated."""

    def make(**invocation: Any) -> AgentsConfig:
        raw = copy.deepcopy(raw_config)
        raw["invocation"].update(invocation)
        return parse_config(raw)

    return make


@pytest.fixture
def prompts_for() -> Callable[[AgentsConfig], dict[str, str]]:
    def read(config: AgentsConfig) -> dict[str, str]:
        return {n: (PROMPTS / f"{n}.md").read_text(encoding="utf-8") for n in config.analysts}

    return read
