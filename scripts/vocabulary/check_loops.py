#!/usr/bin/env python3
"""Keep the detection-loop vocabulary consistent across languages (ADR 0010).

There are three detection loops: inner, middle and outer. Each language spells them one way:

| Where            | Spelling                                                    |
|------------------|-------------------------------------------------------------|
| Prose            | "inner loop", "middle loop", "outer loop"                   |
| Rust             | `DetectionLoop::Inner`, `::Middle`, `::Outer`               |
| Python           | `DetectionLoop.INNER`, `.MIDDLE`, `.OUTER` (`StrEnum`)       |
| JSON, YAML, TOML | field `detection_loop`, values `"inner"`, `"middle"`, `"outer"` |

This gate refuses the spellings that drift in: numbered loops ("Loop 1"), synonyms ("fast loop"),
and per-language identifiers other than the ones above.

Usage:
  python3 -I scripts/vocabulary/check_loops.py     # every tracked file (verify.sh, data scope)

History is exempt: the working log is never rewritten, and the ADR that defines the vocabulary
must quote what it bans. Exit 1 if anything is found.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

RUST = frozenset({".rs"})
PYTHON = frozenset({".py", ".pyi"})
DATA = frozenset({".json", ".yaml", ".yml", ".toml"})
PROSE = frozenset({".md", ".sh", ".txt"})
SCANNED = RUST | PYTHON | DATA | PROSE

EXEMPT_FILES = frozenset({"docs/EVENTS.md"})
EXEMPT_PREFIXES = (
    "docs/progress/",
    "docs/adr/0010-",
    "scripts/vocabulary/",
    "simulator/sentinel_event_logs_dataset/",
    "simulator/sentinel_synthetic_enterprise/",
)

_NAMES = "Inner|Middle|Outer"

# (rule, pattern, applies to suffixes, what to write instead)
RULES: tuple[tuple[str, re.Pattern[str], frozenset[str], str], ...] = (
    (
        "numbered-loop",
        re.compile(r"\bloop[ _-]?[1-3]\b", re.IGNORECASE),
        SCANNED,
        "name the loop: inner, middle or outer",
    ),
    (
        "synonym-loop",
        re.compile(r"\b(?:fast|slow|quick|mid)[ -]loops?\b", re.IGNORECASE),
        SCANNED,
        "use inner loop, middle loop or outer loop",
    ),
    (
        "rust-loop-name",
        re.compile(rf"\b(?:{_NAMES})Loop\b|\bLoop(?:{_NAMES})\b|\b(?:inner|middle|outer)_loop\b"),
        RUST,
        "use DetectionLoop::Inner, ::Middle or ::Outer; a field is detection_loop",
    ),
    (
        "python-loop-name",
        re.compile(
            rf"\b(?:INNER|MIDDLE|OUTER)_LOOP\b|\b(?:{_NAMES})Loop\b|\bLoop(?:{_NAMES})\b"
            r"|\b(?:inner|middle|outer)_loop\b"
        ),
        PYTHON,
        "use DetectionLoop.INNER, .MIDDLE or .OUTER; a field is detection_loop",
    ),
    (
        "data-loop-value",
        re.compile(r"\b(?:inner|middle|outer)_loop\b|\b(?:inner|middle|outer)Loop\b"),
        DATA,
        'use the field detection_loop with "inner", "middle" or "outer"',
    ),
)


@dataclass(frozen=True, slots=True)
class Finding:
    path: str
    line: int
    rule: str
    hint: str

    def __str__(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}: {self.rule}: {self.hint}"


def is_scanned(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in SCANNED


def is_exempt(path: str) -> bool:
    return path in EXEMPT_FILES or path.startswith(EXEMPT_PREFIXES)


def scan_text(path: str, text: str) -> list[Finding]:
    suffix = PurePosixPath(path).suffix.lower()
    active = [(rule, rx, hint) for rule, rx, langs, hint in RULES if suffix in langs]
    return [
        Finding(path, number, rule, hint)
        for number, line in enumerate(text.splitlines(), start=1)
        for rule, rx, hint in active
        if rx.search(line)
    ]


def check(root: Path, paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for path in paths:
        try:
            text = (root / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as err:
            findings.append(Finding(path, 0, "unreadable", type(err).__name__))
            continue
        findings.extend(scan_text(path, text))
    return findings


def tracked_files(root: Path) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not on PATH; cannot list tracked files")
    # Fixed argv: the resolved git binary and constant arguments, no external input.
    out = subprocess.run(  # noqa: S603
        [git, "ls-files", "-z"], cwd=root, capture_output=True, check=True
    ).stdout.decode("utf-8")
    return [p for p in out.split("\0") if p and is_scanned(p) and not is_exempt(p)]


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    paths = tracked_files(root)
    findings = check(root, paths)
    for finding in findings:
        sys.stdout.write(f"{finding}\n")
    if findings:
        sys.stdout.write(
            f"{len(findings)} loop-vocabulary finding(s); see docs/adr/0010-detection-loops.md\n"
        )
        return 1
    sys.stdout.write(f"loop vocabulary consistent in {len(paths)} file(s)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
