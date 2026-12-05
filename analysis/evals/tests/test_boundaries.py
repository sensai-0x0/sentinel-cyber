"""Separation (plan 0003 §4): the system under test never sees the harness or its expectations."""

from __future__ import annotations

import ast
from pathlib import Path

from .conftest import REPO

SUT_SRC = REPO / "analysis" / "agents" / "src"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_the_agents_never_import_the_harness() -> None:
    files = list(SUT_SRC.rglob("*.py"))
    assert files
    for path in files:
        assert not any(n.startswith("sentinel_agent_evals") for n in _imports(path)), path


def test_the_agents_never_read_the_case_corpus() -> None:
    for path in SUT_SRC.rglob("*.py"):
        assert "analysis/evals" not in path.read_text(encoding="utf-8"), path
