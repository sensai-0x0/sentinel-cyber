#!/usr/bin/env python3
"""Refuse sensitive material in git: ground truth, label material, secrets and key files.

Usage:
  python3 -I scripts/check_sensitive.py            # every tracked file (verify.sh, data scope)
  python3 -I scripts/check_sensitive.py --staged   # the index (git pre-commit hook)
  python3 -I scripts/check_sensitive.py --pending  # index + changed + untracked, not ignored
                                                   # (Claude hook: runs before `git add` does)

Findings name the file, the line and the rule, never the matched text: echoing a secret into a
log would be a second leak. Exit 1 if anything is found.

`.env.example` is skipped for content rules: agents may not read it (CLAUDE.md permissions).
Its path is still checked, and a human reviews its content.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import PurePosixPath

MAX_BYTES = 2 * 1024 * 1024
CONTENT_SKIP = {".env.example"}

# --- path rules -----------------------------------------------------------------------------
RESTRICTED_DIRS = {"restricted_ground_truth", "ground_truth_restricted"}
GROUND_TRUTH_FILE = re.compile(
    r"^ground[_-]?truth[^/]*\.(json|ndjson|jsonl|ya?ml|csv|parquet)$", re.IGNORECASE
)
LOCAL_CONFIG = re.compile(r"\.local\.(ya?ml|json|toml|env)$")
ENV_FILE = re.compile(r"^\.env(\..+)?$")
KEY_FILE = re.compile(r"(\.(pem|key|p12|pfx|jks|keystore)|^id_(rsa|dsa|ecdsa|ed25519))$")


def path_findings(path: str) -> Iterator[str]:
    parts = PurePosixPath(path).parts
    name = parts[-1]
    if RESTRICTED_DIRS & set(parts):
        yield "restricted-ground-truth: labels live only on the restricted volume, never in git"
    if GROUND_TRUTH_FILE.search(name) and not name.endswith(".schema.json"):
        yield "ground-truth-file: labels live only on the restricted volume, never in git"
    if LOCAL_CONFIG.search(name):
        yield "local-config: *.local.* files hold machine-local or secret settings"
    if ENV_FILE.match(name) and name != ".env.example":
        yield "env-file: credentials come from the environment, never from a tracked file"
    if KEY_FILE.search(name):
        yield "key-material: private keys and keystores are never committed"


# --- content rules --------------------------------------------------------------------------
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    # scheme://user:password@host with a real-looking password (placeholders are allowed).
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s@/'\"]+)@")),
)
PLACEHOLDER = re.compile(
    r"^(pass(word)?|secret|changeme|change-me|example|redacted|x+|\*+|\.\.\.)$|[$<{]",
    re.IGNORECASE,
)

# Simulator config is public; the seed, an indicator or an exact scenario time would let anyone
# rebuild the ground truth (simulator/emitter/config.py LABEL_KEYS, schedule.py).
SIM_CONFIG = re.compile(r"^simulator/config/[^/]+\.ya?ml$")
SIM_LABEL_KEY = re.compile(r"^\s*(seed|malicious_indicator)\s*:")
SIM_EXACT_TIME = re.compile(r"(?<![A-Za-z0-9_])(day|at)\s*:")
MANIFEST = re.compile(r"(^|/)[^/]*manifest[^/]*\.json$")
MANIFEST_LABEL_KEY = re.compile(r"^(seed|scenario[s_].*|ground_truth.*)$")


def content_findings(path: str, text: str) -> Iterator[str]:
    for number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if rule == "url-credentials" and PLACEHOLDER.search(match.group(1)):
                continue
            yield f"{number}: {rule}: looks like a credential; move it to the environment"
        if SIM_CONFIG.match(path) and not line.lstrip().startswith("#"):
            if SIM_LABEL_KEY.match(line):
                yield f"{number}: simulator-label-key: the seed and indicators are secret"
            elif SIM_EXACT_TIME.search(line):
                yield f"{number}: simulator-exact-time: scenarios take windows, not exact times"
    if MANIFEST.search(path):
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            return
        if isinstance(loaded, dict):
            for key in sorted(loaded):
                if MANIFEST_LABEL_KEY.match(key):
                    yield f"manifest-label-key: '{key}' is label material"


# --- git plumbing ---------------------------------------------------------------------------
def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout  # noqa: S603, S607


def _split(out: bytes) -> list[str]:
    return [p for p in out.decode().split("\0") if p]


def candidates(mode: str) -> list[str]:
    staged = _split(git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"))
    if mode == "staged":
        return staged
    if mode == "pending":
        changed = _split(git("diff", "--name-only", "-z", "--diff-filter=ACMR"))
        untracked = _split(git("ls-files", "-z", "--others", "--exclude-standard"))
        return sorted({*staged, *changed, *untracked})
    return _split(git("ls-files", "-z"))


def read(path: str, staged: bool) -> bytes | None:
    try:
        if staged:
            return git("show", f":{path}")
        with open(path, "rb") as handle:  # noqa: PTH123 - stdlib only, -I mode
            return handle.read(MAX_BYTES + 1)
    except (OSError, subprocess.CalledProcessError):
        return None


def main(argv: list[str]) -> int:
    mode = "staged" if "--staged" in argv else "pending" if "--pending" in argv else "tracked"
    staged = mode == "staged"
    root = git("rev-parse", "--show-toplevel").decode().strip()
    os.chdir(root)
    findings: list[str] = []
    for path in candidates(mode):
        findings += [f"{path}: {f}" for f in path_findings(path)]
        if PurePosixPath(path).name in CONTENT_SKIP:
            continue
        data = read(path, staged)
        if data is None or len(data) > MAX_BYTES or b"\0" in data[:8192]:
            continue
        text = data.decode("utf-8", errors="replace")
        findings += [
            f"{path}:{f}" if f[0].isdigit() else f"{path}: {f}"
            for f in content_findings(path, text)
        ]
    if findings:
        print("Sensitive material found (contents not shown):", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        print(
            "Remove it from the commit. Labels go to the restricted volume, secrets to the"
            " environment. See .agents/rules/security.md.",
            file=sys.stderr,
        )
        return 1
    print(f"no sensitive material in {mode} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
