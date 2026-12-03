"""Shared fixtures. Example files are hostile data: parse them, never run them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[3]
MESSAGE_EXAMPLE = REPO / "schemas" / "udm" / "v2" / "examples" / "incident-message.json"


@pytest.fixture
def message_raw() -> dict[str, Any]:
    """A fresh, mutable copy of the example analysed incident message (origin synthetic)."""
    data: dict[str, Any] = json.loads(MESSAGE_EXAMPLE.read_text(encoding="utf-8"))
    return data
