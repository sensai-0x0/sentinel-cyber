"""Invariant 11: ``pycti`` is pinned with ``==`` and the installed version is that pin."""

from __future__ import annotations

import re
import tomllib
from importlib.metadata import version
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def test_pycti_is_pinned_exactly_and_installed_at_the_pin() -> None:
    deps: list[str] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"][
        "dependencies"
    ]
    (spec,) = [d for d in deps if re.match(r"^pycti\b", d)]
    match = re.fullmatch(r"pycti==([0-9][0-9.]*)", spec.replace(" ", ""))
    assert match, f"pycti must be pinned with ==, got {spec!r}"
    assert version("pycti") == match.group(1)
