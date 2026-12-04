#!/usr/bin/env python3
"""Refuse sensitive material in git: ground truth, label material, secrets and key files.

Usage:
  python3 -I scripts/check_sensitive.py            # every tracked file (verify.sh, data scope)
  python3 -I scripts/check_sensitive.py --staged   # the exact index (git pre-commit hook)
  python3 -I scripts/check_sensitive.py --pending  # index + changed + untracked-not-ignored
                                                   # (Claude hook, before `git add` has run)
  python3 -I scripts/check_sensitive.py --push [REV...]
      # every blob added or changed by commits that are not on a remote yet (pre-push hook,
      # Claude hook, CI). REV defaults to `--branches --tags --not --remotes`. A secret that was
      # committed and then deleted is still found: history is what a push publishes.

Findings name the file, the line and the rule, never the matched text: echoing a secret into a
log would be a second leak. A file that cannot be read or is too large to scan is a finding,
not a silent skip. Exit 1 if anything is found.

`.env.example` is skipped for content rules: agents may not read it (CLAUDE.md permissions).
Its path is still checked, and a human reviews its content.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath

MAX_BYTES = 16 * 1024 * 1024
CONTENT_SKIP = {".env.example"}
CODE_SUFFIXES = {".py", ".rs", ".sh", ".ts", ".js"}


def _norm(part: str) -> str:
    return re.sub(r"[-_ .]", "", part.lower())


# --- path rules -----------------------------------------------------------------------------
LOCAL_CONFIG = re.compile(r"\.local\.(ya?ml|json|toml|env)$", re.IGNORECASE)
ENV_FILE = re.compile(r"^(\.env(\..+)?|\.envrc|.+\.env)$", re.IGNORECASE)
KEY_FILE = re.compile(
    r"(\.(pem|key|p12|pfx|jks|keystore|ppk)$"
    r"|^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$"
    r"|^(\.netrc|\.git-credentials|\.pypirc|credentials\.json)$)",
    re.IGNORECASE,
)


def path_findings(path: str) -> Iterator[str]:
    parts = PurePosixPath(path).parts
    name = parts[-1]
    suffix = PurePosixPath(name).suffix.lower()
    # Any spelling: restricted_ground_truth, Ground-Truth-Restricted, labels/groundtruth, ...
    if any("groundtruth" in _norm(part) for part in parts[:-1]):
        yield "ground-truth-dir: labels live only on the restricted volume, never in git"
    elif (
        "groundtruth" in _norm(name)
        and not name.lower().endswith(".schema.json")
        and suffix not in CODE_SUFFIXES
    ):
        yield "ground-truth-file: labels live only on the restricted volume, never in git"
    if LOCAL_CONFIG.search(name):
        yield "local-config: *.local.* files hold machine-local or secret settings"
    if ENV_FILE.match(name) and name.lower() != ".env.example":
        yield "env-file: credentials come from the environment, never from a tracked file"
    if KEY_FILE.search(name):
        yield "key-material: private keys, keystores and credential files are never committed"


# --- content rules --------------------------------------------------------------------------
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)
# Values checked against PLACEHOLDER as a whole (group 1 is the value).
VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # scheme://user:password@host
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s@'\"]+)@")),
    # OPENCTI_TOKEN=..., RABBITMQ_DEFAULT_PASS: ..., SOME_API_KEY = "..."
    (
        "credential-assignment",
        re.compile(
            r"\b[A-Z][A-Z0-9_]*(?:TOKEN|PASS|PASSWORD|SECRET|API_?KEY)\b\s*[:=]\s*[\"']?"
            r"([^\s\"',;)}]{8,})"
        ),
    ),
)
# A value is a placeholder only when the whole value is one: a variable reference, a template
# slot or a well-known dummy word. `Pa$sW0rd9` is not a placeholder just because it holds a `$`.
PLACEHOLDER = re.compile(
    r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\{[A-Za-z_][A-Za-z0-9_]*:?-[^}]*\}|<[^>]+>|\{\{[^}]+\}\}"
    r"|(?i:pass(word)?|secret|changeme|change-me|change_me|example|redacted|placeholder|dummy)"
    r"|x+|X+|\*+|\.\.\.|os\.environ.*|env\(.*|settings\..*)$"
)
# The simulator seed is a secret anywhere: compose files, CI, Makefiles, docs.
SEED_ASSIGNMENT = re.compile(r"SENTINEL_SIM_SEED\s*[:=]\s*[\"']?\d")

# Simulator config is public; the seed, an indicator or an exact scenario time would let anyone
# rebuild the ground truth (simulator/emitter/config.py LABEL_KEYS, schedule.py). Comments are
# checked too: `# seed: 42017` leaks as well as `seed: 42017`.
SIM_YAML = re.compile(r"^simulator/.+\.ya?ml$")
SIM_CONFIG = re.compile(r"^simulator/config/[^/]+\.ya?ml$")
SIM_LABEL_KEY = re.compile(r"(^|[\s{,#-])(seed|malicious_indicator)\s*:")
SIM_EXACT_TIME = re.compile(r"(?<![A-Za-z0-9_])(day|at)\s*:")
MANIFEST = re.compile(r"(^|/)[^/]*manifest[^/]*\.json$", re.IGNORECASE)
MANIFEST_LABEL_KEY = re.compile(r"^(seed|scenario[s_].*|ground_?truth.*)$", re.IGNORECASE)
# Keys every legacy ground-truth record carries (ground-truth.schema.json `required`).
GROUND_TRUTH_KEYS = ('"scenario_ref"', '"label"', '"event_ids"')


def _constant_name(value: str) -> bool:
    """`MICROSOFT.KEYVAULT/VAULTS/SECRETS/READ`: an identifier, not a credential."""
    return value == value.upper() and not any(c.isdigit() for c in value)


def _walk_keys(value: object) -> Iterator[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from _walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_keys(child)


def content_findings(path: str, text: str) -> Iterator[str]:
    sim_yaml = bool(SIM_YAML.match(path))
    sim_config = bool(SIM_CONFIG.match(path))
    for number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                yield f"{number}: {rule}: looks like a credential; move it to the environment"
        for rule, pattern in VALUE_PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(1)
                if not PLACEHOLDER.match(value) and not _constant_name(value):
                    yield f"{number}: {rule}: looks like a credential; move it to the environment"
                    break
        if SEED_ASSIGNMENT.search(line):
            yield f"{number}: simulator-seed: the seed is secret; set it only in the environment"
        if sim_yaml and SIM_LABEL_KEY.search(line):
            yield f"{number}: simulator-label-key: the seed and indicators are secret"
        elif sim_config and SIM_EXACT_TIME.search(line):
            yield f"{number}: simulator-exact-time: scenarios take windows, not exact times"
    lower = path.lower()
    if (
        lower.endswith((".json", ".jsonl", ".ndjson"))
        and not lower.endswith(".schema.json")
        and all(key in text for key in GROUND_TRUTH_KEYS)
    ):
        yield "ground-truth-content: records carry scenario_ref, label and event_ids"
    if MANIFEST.search(path):
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            return
        for key in sorted(set(_walk_keys(loaded))):
            if MANIFEST_LABEL_KEY.match(key):
                yield f"manifest-label-key: '{key}' is label material"


def decode(data: bytes) -> str | None:
    """Text, or None for binary. UTF-16 with a BOM is text, not binary."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


# --- git plumbing ---------------------------------------------------------------------------
def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout  # noqa: S603, S607


def _split(out: bytes) -> list[str]:
    return [p for p in out.decode().split("\0") if p]


Reader = Callable[[], bytes]


def _disk(path: str) -> Reader:
    def read() -> bytes:
        with open(path, "rb") as handle:  # noqa: PTH123 - stdlib only, -I mode
            return handle.read(MAX_BYTES + 1)

    return read


def _index(path: str) -> Reader:
    return lambda: git("cat-file", "blob", f":{path}")


def _blob(sha: str) -> Reader:
    return lambda: git("cat-file", "blob", sha)


def _staged_paths() -> list[str]:
    # d = everything except deletions, so type changes (T) are included.
    return _split(git("diff", "--cached", "--name-only", "-z", "--diff-filter=d"))


def candidates(mode: str, revs: list[str]) -> Iterator[tuple[str, Reader]]:
    if mode == "staged":
        for path in _staged_paths():
            yield path, _index(path)
    elif mode == "pending":
        staged = _staged_paths()
        for path in staged:
            yield path, _index(path)
        changed = _split(git("diff", "--name-only", "-z", "--diff-filter=d"))
        untracked = _split(git("ls-files", "-z", "--others", "--exclude-standard"))
        for path in sorted({*changed, *untracked} - set(staged)):
            yield path, _disk(path)
    elif mode == "push":
        seen: set[tuple[str, str]] = set()
        commits = git("rev-list", *(revs or ["--branches", "--tags", "--not", "--remotes"]))
        for commit in commits.decode().split():
            # -m: diff a merge against each parent. Without it diff-tree prints nothing for a
            # merge, so a file added while resolving one would never be scanned.
            raw = git(
                "diff-tree", "-m", "-r", "-z", "--root", "--no-commit-id", "--diff-filter=d", commit
            )
            fields = raw.decode().split("\0")
            for meta, path in zip(fields[0::2], fields[1::2], strict=False):
                parts = meta.split()
                if len(parts) < 4 or parts[1] == "160000":  # submodule: nothing to read
                    continue
                sha = parts[3]
                if (path, sha) not in seen:
                    seen.add((path, sha))
                    yield path, _blob(sha)
    else:
        for path in _split(git("ls-files", "-z")):
            yield path, _disk(path)


def main(argv: list[str]) -> int:
    mode = "tracked"
    revs: list[str] = []
    if argv[:1] == ["--staged"]:
        mode = "staged"
    elif argv[:1] == ["--pending"]:
        mode = "pending"
    elif argv[:1] == ["--push"]:
        mode, revs = "push", argv[1:]
    elif argv:
        print(__doc__, file=sys.stderr)
        return 2
    os.chdir(git("rev-parse", "--show-toplevel").decode().strip())
    findings: list[str] = []
    for path, reader in candidates(mode, revs):
        findings += [f"{path}: {f}" for f in path_findings(path)]
        if PurePosixPath(path).name in CONTENT_SKIP:
            continue
        try:
            data = reader()
        except (OSError, subprocess.CalledProcessError):
            findings.append(f"{path}: unreadable: could not be read, so it was not checked")
            continue
        if len(data) > MAX_BYTES:
            findings.append(f"{path}: too-large: over {MAX_BYTES >> 20} MiB, so it was not checked")
            continue
        text = decode(data)
        if text is None:
            continue  # binary: path rules above still apply
        findings += [
            f"{path}:{f}" if f[0].isdigit() else f"{path}: {f}"
            for f in content_findings(path, text)
        ]
    if findings:
        print("Sensitive material found (contents not shown):", file=sys.stderr)
        for finding in sorted(set(findings)):
            print(f"  {finding}", file=sys.stderr)
        print(
            "Remove it before it is committed or pushed. Labels go to the restricted volume,"
            " secrets to the environment. A pushed secret must be rotated. See"
            " .agents/rules/security.md.",
            file=sys.stderr,
        )
        return 1
    print(f"no sensitive material ({mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
