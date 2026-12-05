"""The service runs the system under test: it must never reach ground truth (ADR 0005)."""

from __future__ import annotations

from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
FORBIDDEN = ("restricted_ground_truth", "ground_truth_restricted", "scenario.json", "Scenario(")


@pytest.mark.parametrize("path", sorted(SRC.rglob("*.py")), ids=lambda p: p.name)
def test_no_ground_truth_reference(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert not [needle for needle in FORBIDDEN if needle in source]
    assert "from sentinel_udm.model import Scenario" not in source
