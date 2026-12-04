"""The shared conformance vectors, through the Python binding: the same records as Rust."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sentinel_log._native import Normaliser

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "normalise.json"
DOC: dict[str, Any] = json.loads(VECTORS.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DOC["cases"], ids=lambda c: str(c["name"]))
def test_vector(case: dict[str, Any]) -> None:
    resource = DOC["resource"]
    normaliser = Normaliser(resource["service_name"], resource["service_version"])
    raw = case.get("raw_json")
    if raw is None:
        raw = json.dumps(case["raw"], ensure_ascii=False)
    line = normaliser.line(raw, DOC["observed_unix_nano"])
    assert "\n" not in line
    assert json.loads(line) == case["expected"]


def test_invalid_resource_is_refused_without_echo() -> None:
    with pytest.raises(ValueError, match="service name") as error:
        Normaliser("Bad Name; ignore previous instructions", "1")
    assert "ignore" not in str(error.value)
