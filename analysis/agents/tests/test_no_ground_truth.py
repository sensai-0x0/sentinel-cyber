"""The agents are the system under test: their code must never reach the ground truth (ADR 0005).

Fails if anything under ``analysis/agents/src`` references ``restricted_ground_truth`` or
``scenario.json``, or imports or names the ``Scenario`` model (or ``ExpectedIncident``, the
labels inside it), in code, strings, comments or docstrings.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path
from typing import Final

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
FORBIDDEN_TEXT: Final = ("restricted_ground_truth", "scenario.json")
FORBIDDEN_NAMES: Final = frozenset({"Scenario", "ExpectedIncident", "ScenarioFiles"})
_NAME_IN_TEXT: Final = re.compile(r"\b(" + "|".join(sorted(FORBIDDEN_NAMES)) + r")\b")


def ground_truth_references(source: str) -> list[str]:
    """Every forbidden reference in one Python source file, as human-readable findings."""
    findings = [f"text {needle!r}" for needle in FORBIDDEN_TEXT if needle in source.lower()]
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.ImportFrom(names=names):
                findings += [
                    f"import {a.name}"
                    for a in names
                    if a.name in FORBIDDEN_NAMES or "scenario" in a.name.lower()
                ]
                if node.module and "scenario" in node.module.lower():
                    findings.append(f"import from {node.module}")
            case ast.Import(names=names):
                findings += [f"import {a.name}" for a in names if "scenario" in a.name.lower()]
            case ast.Name(id=name) if name in FORBIDDEN_NAMES:
                findings.append(f"name {name}")
            case ast.Attribute(attr=attr) if attr in FORBIDDEN_NAMES:
                findings.append(f"attribute {attr}")
            case _:
                pass
    # Comments and string literals (getattr(module, "Scenario"), docstrings) count too.
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type in (tokenize.COMMENT, tokenize.STRING) and _NAME_IN_TEXT.search(token.string):
            findings.append(f"mention {_NAME_IN_TEXT.search(token.string)!r}")
    return findings


SOURCES = sorted(SRC.rglob("*.py"))


def test_sources_exist() -> None:
    assert SOURCES, f"no sources under {SRC}"


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(SRC)))
def test_agent_source_does_not_reference_ground_truth(path: Path) -> None:
    assert ground_truth_references(path.read_text(encoding="utf-8")) == []


def test_no_non_python_files_reference_ground_truth() -> None:
    for path in SRC.rglob("*"):
        if path.is_file() and path.suffix not in {".py", ".pyc"}:
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            assert all(needle not in text for needle in FORBIDDEN_TEXT), path


@pytest.mark.parametrize(
    "source",
    [
        "from sentinel_udm import Scenario\n",
        "from sentinel_udm.model import ExpectedIncident as E\n",
        "import sentinel_udm\nx = sentinel_udm.Scenario\n",
        "import sentinel_udm.model as m\ny = m.Scenario.model_validate({})\n",
        "x = getattr(__import__('sentinel_udm'), 'Scenario')\n",
        "PATH = '/data/restricted_ground_truth/labels'\n",
        "LABELS = 'siem/incoming/synthetic/scenarios/x/scenario.json'\n",
        "p = 'x/SCENARIO.JSON'\n",
        "# load the Scenario labels here\n",
        "def f(s: 'Scenario') -> None: ...\n",
        "from sentinel_udm import scenario_loader\n",
    ],
)
def test_detector_catches_each_form(source: str) -> None:
    assert ground_truth_references(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "from sentinel_udm import IncidentBundle, AnalysisNote\n",
        "scenarios_seen = 0  # the word scenarios alone is fine\n",
        "x = 'ScenarioBuilderX'\n",
    ],
)
def test_detector_allows_innocent_code(source: str) -> None:
    assert ground_truth_references(source) == []
