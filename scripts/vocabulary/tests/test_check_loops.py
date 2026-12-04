"""The loop-vocabulary gate: one name per detection loop, spelled per language (ADR 0010)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_loops as cl


def _rules(path: str, text: str) -> list[str]:
    return [f.rule for f in cl.scan_text(path, text)]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("docs/a.md", "The inner loop runs on every event."),
        ("docs/a.md", "Middle loop and outer loop."),
        ("crates/x/src/lib.rs", "match l { DetectionLoop::Inner => {} }"),
        ("crates/x/src/lib.rs", "loop { break; }"),
        ("packages/x/m.py", "if detection_loop is DetectionLoop.OUTER:"),
        ("packages/x/m.py", "await asyncio.get_event_loop()"),
        ("schemas/x.json", '{"detection_loop": "middle"}'),
        ("analysis/c.yaml", "detection_loop: outer"),
    ],
)
def test_canonical_spellings_pass(path: str, text: str) -> None:
    assert _rules(path, text) == []


@pytest.mark.parametrize(
    ("path", "text", "rule"),
    [
        ("docs/a.md", "Loop 1 detects explicit evidence.", "numbered-loop"),
        ("docs/a.md", "loop-3 hypotheses", "numbered-loop"),
        ("analysis/c.yaml", "stage: loop_2", "numbered-loop"),
        ("docs/a.md", "the fast loop and the slow loop", "synonym-loop"),
        ("docs/a.md", "a mid-loop enrichment", "synonym-loop"),
        ("crates/x/src/lib.rs", "pub struct InnerLoop;", "rust-loop-name"),
        ("crates/x/src/lib.rs", "fn run(l: LoopOuter) {}", "rust-loop-name"),
        ("crates/x/src/lib.rs", "let inner_loop = 3;", "rust-loop-name"),
        ("packages/x/m.py", "OUTER_LOOP = 'outer'", "python-loop-name"),
        ("packages/x/m.py", "class MiddleLoop(StrEnum):", "python-loop-name"),
        ("schemas/x.json", '{"loop": "inner_loop"}', "data-loop-value"),
        ("analysis/c.yaml", "innerLoop: true", "data-loop-value"),
    ],
)
def test_off_vocabulary_spellings_fail(path: str, text: str, rule: str) -> None:
    assert rule in _rules(path, text)


def test_finding_names_file_line_and_rule() -> None:
    findings = cl.scan_text("docs/a.md", "fine\nLoop 2 enriches\n")
    assert [(f.path, f.line, f.rule) for f in findings] == [("docs/a.md", 2, "numbered-loop")]


def test_language_rules_apply_only_to_their_language() -> None:
    # Identifier rules are per language: prose may quote a banned identifier to explain the ban.
    assert _rules("docs/a.md", "`inner_loop` is not a name we use") == []
    assert _rules("packages/x/m.py", "pub struct InnerLoop;") == ["python-loop-name"]


@pytest.mark.parametrize(
    "path",
    [
        "docs/EVENTS.md",
        "docs/progress/2026-12-04.md",
        "docs/adr/0010-detection-loops.md",
        "scripts/vocabulary/tests/test_check_loops.py",
        "simulator/sentinel_event_logs_dataset/README.md",
    ],
)
def test_history_and_the_definition_are_exempt(path: str) -> None:
    assert cl.is_exempt(path)


def test_unscanned_suffixes_are_skipped() -> None:
    assert not cl.is_scanned("assets/diagram.png")
    assert cl.is_scanned("crates/x/src/lib.rs")


def test_check_reports_unreadable_file_as_finding(tmp_path: Path) -> None:
    findings = cl.check(tmp_path, ["missing.md"])
    assert [f.rule for f in findings] == ["unreadable"]


def test_check_scans_files_under_root(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.md").write_text("Loop 3 proposes rules.\n", encoding="utf-8")
    (tmp_path / "docs" / "b.md").write_text("The outer loop proposes rules.\n", encoding="utf-8")
    findings = cl.check(tmp_path, ["docs/a.md", "docs/b.md"])
    assert [(f.path, f.rule) for f in findings] == [("docs/a.md", "numbered-loop")]
