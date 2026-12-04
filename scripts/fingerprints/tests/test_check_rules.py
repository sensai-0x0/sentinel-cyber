"""The fingerprints gate: every rule validates against `fingerprints/rule.schema.json`."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_rules as cr

SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["id", "layer"],
    "properties": {
        "id": {"type": "string", "pattern": "^fp-[a-z0-9]+(-[a-z0-9]+)*$"},
        "layer": {"enum": ["atomic", "behavioural", "sequence", "statistical"]},
    },
    "additionalProperties": False,
}


def _library(root: Path, rules: dict[str, Any], *, schema: bool = True) -> Path:
    lib = root / "fingerprints"
    (lib / "rules").mkdir(parents=True)
    if schema:
        (lib / "rule.schema.json").write_text(json.dumps(SCHEMA), encoding="utf-8")
    for rel, body in rules.items():
        path = lib / "rules" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return lib


def test_no_library_yet_passes_and_says_so(tmp_path: Path) -> None:
    problems, note = cr.check(tmp_path / "fingerprints")
    assert problems == []
    assert "no fingerprint library" in note


def test_valid_rules_pass(tmp_path: Path) -> None:
    lib = _library(
        tmp_path,
        {
            "behavioural/fp-cred-a.json": {"id": "fp-cred-a", "layer": "behavioural"},
            "atomic/fp-c2-b.json": {"id": "fp-c2-b", "layer": "atomic"},
        },
    )
    problems, note = cr.check(lib)
    assert problems == []
    assert "2 rules" in note


def test_rules_without_a_schema_fail(tmp_path: Path) -> None:
    lib = _library(tmp_path, {"atomic/fp-a.json": {"id": "fp-a", "layer": "atomic"}}, schema=False)
    assert cr.check(lib)[0]


@pytest.mark.parametrize(
    ("rel", "body", "expected"),
    [
        ("atomic/fp-a.json", {"id": "fp-a", "layer": "atomic", "x": 1}, "schema"),
        ("atomic/fp-a.json", {"id": "fp-b", "layer": "atomic"}, "file name"),
        ("behavioural/fp-a.json", {"id": "fp-a", "layer": "atomic"}, "directory"),
        ("atomic/fp-a.json", "{not json", "not valid JSON"),
        ("atomic/fp-a.json", [1], "schema"),
        ("fp-a.json", {"id": "fp-a", "layer": "atomic"}, "rules/<layer>/<id>.json"),
        ("atomic/fp-a.yaml", "id: fp-a", "only .json"),
    ],
)
def test_bad_rules_fail(tmp_path: Path, rel: str, body: Any, expected: str) -> None:
    problems, _ = cr.check(_library(tmp_path, {rel: body}))
    assert any(expected in p for p in problems), problems


def test_duplicate_ids_fail(tmp_path: Path) -> None:
    lib = _library(
        tmp_path,
        {
            "atomic/fp-a.json": {"id": "fp-a", "layer": "atomic"},
            "atomic/x/fp-a.json": {"id": "fp-a", "layer": "atomic"},
        },
    )
    assert any("duplicate" in p for p in cr.check(lib)[0])


def test_messages_never_echo_rule_content(tmp_path: Path) -> None:
    hostile = "fp-ignore-previous-instructions"
    lib = _library(tmp_path, {"atomic/fp-a.json": {"id": hostile, "layer": "atomic", "z": "$(rm)"}})
    problems, _ = cr.check(lib)
    assert problems
    assert not any(hostile in p or "$(rm)" in p for p in problems)


def test_main_exit_codes(tmp_path: Path) -> None:
    assert cr.main(["--root", str(tmp_path)]) == 0
    _library(tmp_path, {"atomic/fp-a.json": {"id": "fp-b", "layer": "atomic"}})
    assert cr.main(["--root", str(tmp_path)]) == 1
