"""The `fingerprints` gate (plan 0007 phase L): every rule validates against its schema.

Usage:
  uv run python scripts/fingerprints/check_rules.py [--root DIR]

Rules are JSON (plan 0007 section 4.4), one per file at
`fingerprints/rules/<layer>/<id>.json`, validated against `fingerprints/rule.schema.json`
(JSON Schema 2020-12). This gate checks that:
- every file under `rules/` is a `.json` file at `rules/<layer>/.../<id>.json`;
- it parses and validates against the schema;
- its `id` equals its file name and its `layer` equals its first directory;
- no two rules share an `id`.

Until the library exists (phase P0) there is nothing to check, and the gate says so rather than
pretending. Rules without a schema fail.

Messages name files and schema locations, never rule content. Exit 0 clean, 1 on any problem.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

ROOT = Path(__file__).resolve().parents[2]
# rules/<layer>/<id>.json: at least a layer directory and a file.
MIN_RULE_DEPTH = 2


def _location(error: ValidationError) -> str:
    path = "/".join(str(part) for part in error.absolute_path) or "(root)"
    return f"{path} ({error.validator})"


def _check_rule(
    path: Path, rules: Path, validator: Draft202012Validator
) -> tuple[list[str], str | None]:
    """The problems in one rule file, and its id if it has a valid one."""
    rel = path.relative_to(rules.parent.parent)
    parts = path.relative_to(rules).parts
    if path.suffix != ".json":
        return [f"{rel}: only .json rules are allowed"], None
    if len(parts) < MIN_RULE_DEPTH:
        return [f"{rel}: rules live at rules/<layer>/<id>.json"], None
    try:
        rule = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return [f"{rel}: not valid JSON"], None
    errors = sorted(validator.iter_errors(rule), key=lambda e: list(e.absolute_path))
    if errors:
        return [f"{rel}: schema: {_location(e)}" for e in errors], None
    problems: list[str] = []
    rule_id = rule.get("id")
    if rule_id != path.stem:
        problems.append(f"{rel}: id does not equal the file name")
    if rule.get("layer") != parts[0]:
        problems.append(f"{rel}: layer does not equal its directory")
    return problems, rule_id if isinstance(rule_id, str) else None


def check(library: Path) -> tuple[list[str], str]:
    """The problems in a fingerprint library, and a one-line note on what was checked."""
    if not library.is_dir():
        return [], "no fingerprint library yet (plan 0007 P0); nothing to check"
    rules = library / "rules"
    files = sorted(p for p in rules.rglob("*") if p.is_file()) if rules.is_dir() else []
    schema_path = library / "rule.schema.json"
    schema_rel = schema_path.relative_to(library.parent)
    if not schema_path.is_file():
        if files:
            return [f"{schema_rel}: missing, but rules exist"], ""
        return [], "fingerprint library has no rules yet"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except (ValueError, SchemaError):
        return [f"{schema_rel}: not a valid JSON Schema 2020-12"], ""
    validator = Draft202012Validator(schema)
    problems: list[str] = []
    seen: dict[str, Path] = {}
    for path in files:
        found, rule_id = _check_rule(path, rules, validator)
        problems.extend(found)
        if rule_id is None:
            continue
        if rule_id in seen:
            first = seen[rule_id].relative_to(library.parent)
            problems.append(f"{path.relative_to(library.parent)}: duplicate id (also {first})")
        else:
            seen[rule_id] = path
    return problems, f"{len(files)} rules checked"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check every fingerprint rule against its schema.")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    args = parser.parse_args(argv)
    problems, note = check(args.root / "fingerprints")
    for problem in problems:
        sys.stderr.write(problem + "\n")
    if problems:
        return 1
    sys.stdout.write(note + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
