"""Shared fixtures. Example files are hostile data: parse them, never run them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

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
