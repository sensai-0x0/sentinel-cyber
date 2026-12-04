"""The `fingerprints` gate (plan 0007 section 4.4): the rule library is valid, pinned and covered.

Usage:
  uv run python scripts/fingerprints/check_rules.py [--root DIR] [--base REF]
  uv run python scripts/fingerprints/check_rules.py --write-lock [--root DIR] [--base REF]

`--base` (default `origin/develop`) names the ref whose merge-base with HEAD holds the baseline
lock. Rules are parsed strictly: a duplicate key or a non-integer number is an error.

Rules are JSON (plan 0007 section 4.4), one per file at `fingerprints/rules/<layer>/<id>.json`.
This gate checks, per rule file, that:
- it is a `.json` file at `rules/<layer>/.../<id>.json`;
- it parses and validates against `fingerprints/rule.schema.json` (JSON Schema 2020-12);
- its `id` equals its file name and its `layer` equals its first directory;
- no two rules share an `id`.

Then, across the library, what the schema cannot express:
- **References.** Every sequence step names an existing behavioural rule. Steps can only be
  behavioural, so a cycle cannot form. Every `step_only` rule is used by a sequence (otherwise
  it could never contribute anything).
- **Layers.** No statistical rule yet: its evaluator is plan 0004 item 6, and until then the
  loader refuses the layer, which would stop the service.
- **ATT&CK and ATLAS.** Each technique and tactic exists in the pinned release (ATT&CK v20.1,
  ATLAS 2026.11), the tactic is one of the technique's tactics, and a technique with
  sub-techniques is not used where a sub-technique should be (detection-engineering.md).
- **OCSF 1.10.0.** A behavioural rule's class and activities exist; each field path resolves to
  an attribute of the class (or is `unmapped.<path>`); each operator fits the attribute's type.
  An atomic field resolves in at least one class; a sequence key resolves in every step's class.
- **Version discipline.** `fingerprints/fingerprints.lock` lists `id version sha256` of each rule's
  canonical JSON, and `id retired` for each removed rule. The history is checked against the lock
  at merge-base(HEAD, `--base`), read with `git show`, so the change under review cannot edit its
  own baseline. Against it, the gate fails when:
  - a rule's hash changed without a version increase;
  - a version changed while the logic did not;
  - a version went down;
  - an id disappeared without a tombstone;
  - a tombstone was removed;
  - a retired id comes back.
  If the merge-base has no lock (no library on develop yet), the gate says so and checks against
  the work tree's lock alone. `--write-lock` applies the same rules, tombstones removed ids, and
  refuses rather than writing a lock the gate would reject.
- **Coverage.** `fingerprints/coverage.json` links every rule to true-positive and true-negative
  events in scenarios under `siem/incoming/synthetic/scenarios/`. Every linked event exists in
  its scenario and is of the rule's kind: its class and named activities (for a sequence, some
  step's; for an atomic rule, an event carrying one of its fields). A true negative is never an
  event the committed scenario.json expects in an attack. Every rule has a true positive. A `gap`
  says what is missing; it is required when a rule has no true negative, or when a critical rule
  has fewer than three benign look-alikes, and the gate prints every gap on every run. Rule
  files never name a scenario.

The pinned catalogues come from `.cache/` (`scripts/fetch-attack.sh`, `fetch-atlas.sh`,
`fetch-ocsf.sh`); a missing catalogue is a failure, never a skip.

Messages name files and locations, never rule content. Exit 0 clean, 1 on any problem.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

ROOT = Path(__file__).resolve().parents[2]
# rules/<layer>/<id>.json: at least a layer directory and a file.
MIN_RULE_DEPTH = 2
ATTACK_VERSION = "20.1"
ATLAS_VERSION = "2026.11"
OCSF_VERSION = "1.10.0"
SCENARIOS = Path("siem/incoming/synthetic/scenarios")
LOCK_NAME = "fingerprints.lock"
COVERAGE_NAME = "coverage.json"
RULE_ID = re.compile(r"^fp-[a-z0-9]+(-[a-z0-9]+)*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
EVENT_ID = re.compile(r"^evt--[0-9a-f-]{36}$")
SCENARIO_NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
LOCK_HEADER = (
    "# Fingerprint version lock (plan 0007 section 4.4): `id version sha256` of each\n"
    "# rule's canonical JSON (keys sorted, no insignificant whitespace, UTF-8), and\n"
    "# `id retired` for each removed rule. Checked against the lock at the merge-base\n"
    "# with origin/develop. Written by\n"
    "# `uv run python scripts/fingerprints/check_rules.py --write-lock`; never edit by hand.\n"
)

# OCSF base types each operator accepts ("object" is a non-scalar attribute; None is unmapped).
STRING_OPS = {"equals_ci", "in_ci", "contains_ci", "starts_with_ci", "ends_with_ci", "regex"}
INTEGER_TYPES = {"integer_t", "long_t"}
OP_TYPES: dict[str, set[str]] = {
    **{op: {"string_t"} for op in STRING_OPS},
    "equals": {"string_t", "integer_t", "long_t", "boolean_t"},
    "in": {"string_t", "integer_t", "long_t"},
    "mask_any": INTEGER_TYPES,
    "mask_all": INTEGER_TYPES,
    "gt": INTEGER_TYPES | {"float_t"},
    "lt": INTEGER_TYPES | {"float_t"},
    "cidr": {"ip_t"},
}

Rule = dict[str, Any]


@dataclass(frozen=True)
class OcsfClass:
    """One OCSF class: its uid, activity ids by snake-case name, and a field resolver."""

    uid: int
    activity_ids: Mapping[str, int]
    # Dotted path -> type: "ip_t" for IP addresses, else the base type (string_t, integer_t, ...),
    # "object" for objects; None when the path is not an attribute of the class.
    resolve: Callable[[str], str | None]

    @property
    def activities(self) -> frozenset[str]:
        return frozenset(self.activity_ids)


@dataclass(frozen=True)
class Catalogues:
    """The pinned references a library is checked against."""

    tactics_of: Mapping[str, frozenset[str]]  # technique -> its tactics (ATT&CK and ATLAS)
    tactics: frozenset[str]
    with_subtechniques: frozenset[str]
    classes: Mapping[str, OcsfClass]


# --- strict JSON --------------------------------------------------------------------------------
class StrictJsonError(ValueError):
    """JSON that parses, but not the same way everywhere: duplicate keys or non-integer numbers."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonError("duplicate key")
        out[key] = value
    return out


def _no_float(_text: str) -> Any:  # noqa: ANN401 - json.loads hook signature
    raise StrictJsonError("non-integer number")


def _integers_only(value: object) -> None:
    """Defence in depth: no float survives, whatever parsed the value."""
    if isinstance(value, float):
        raise StrictJsonError("non-integer number")
    if isinstance(value, dict):
        for child in value.values():
            _integers_only(child)
    elif isinstance(value, list):
        for child in value:
            _integers_only(child)


def strict_loads(text: str) -> Any:  # noqa: ANN401 - a JSON document
    """json.loads that refuses duplicate keys (H2) and any non-integer number (H3).

    json.loads keeps the last of two duplicate keys, while a reviewer may read the first; and
    jsonschema counts 50.0 as an integer, while Rust's serde does not.
    """
    value = json.loads(
        text, object_pairs_hook=_unique_keys, parse_float=_no_float, parse_constant=_no_float
    )
    _integers_only(value)
    return value


# --- per-file checks ----------------------------------------------------------------------------
# A path prints as it is only when every part is a plain name; any other path (ESC, newline,
# bidi controls, non-ASCII) prints escaped, so a file name cannot forge a log line (L13).
PLAIN_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _show(path: Path | str) -> str:
    parts = Path(path).parts
    if parts and all(PLAIN_PART.match(part) for part in parts):
        return str(path)
    return ascii(str(path))


def _location(error: ValidationError) -> str:
    path = "/".join(str(part) for part in error.absolute_path) or "(root)"
    return f"{path if path.isascii() and path.isprintable() else ascii(path)} ({error.validator})"


def _check_rule(
    path: Path, rules: Path, validator: Draft202012Validator
) -> tuple[list[str], Rule | None]:
    """The problems in one rule file, and the rule if it is valid."""
    rel = _show(path.relative_to(rules.parent.parent))
    parts = path.relative_to(rules).parts
    if path.suffix != ".json":
        return [f"{rel}: only .json rules are allowed"], None
    if len(parts) < MIN_RULE_DEPTH:
        return [f"{rel}: rules live at rules/<layer>/<id>.json"], None
    try:
        rule = strict_loads(path.read_text(encoding="utf-8"))
    except StrictJsonError as error:
        return [f"{rel}: not valid JSON ({error})"], None
    except (ValueError, UnicodeDecodeError):
        return [f"{rel}: not valid JSON"], None
    errors = sorted(validator.iter_errors(rule), key=lambda e: list(e.absolute_path))
    if errors:
        return [f"{rel}: schema: {_location(e)}" for e in errors], None
    problems: list[str] = []
    if rule.get("id") != path.stem:
        problems.append(f"{rel}: id does not equal the file name")
    if rule.get("layer") != parts[0]:
        problems.append(f"{rel}: layer does not equal its directory")
    return problems, None if problems else rule


# --- references and layers ----------------------------------------------------------------------
def check_references(rules: Mapping[str, Rule], where: Mapping[str, str]) -> list[str]:
    problems: list[str] = []
    used: set[str] = set()
    for rule_id, rule in sorted(rules.items()):
        if rule["layer"] == "statistical":
            problems.append(
                f"{where[rule_id]}: statistical layer not implemented (plan 0004 item 6); "
                "the loader would refuse to start"
            )
        for i, step in enumerate(rule.get("sequence", {}).get("steps", [])):
            target = rules.get(step["ref"])
            used.add(step["ref"])
            if target is None:
                problems.append(f"{where[rule_id]}: sequence/steps/{i}/ref: no such rule")
            elif target["layer"] != "behavioural":
                problems.append(f"{where[rule_id]}: sequence/steps/{i}/ref: not a behavioural rule")
    for rule_id, rule in sorted(rules.items()):
        if rule.get("step_only") and rule_id not in used:
            problems.append(f"{where[rule_id]}: step_only, but no sequence uses it")
    return problems


# --- ATT&CK, ATLAS and OCSF ---------------------------------------------------------------------
def check_attack(rule: Rule, where: str, cat: Catalogues) -> list[str]:
    problems: list[str] = []
    for i, entry in enumerate(rule["attack"]):
        technique, tactic = entry["technique"], entry["tactic"]
        tactics = cat.tactics_of.get(technique)
        if tactics is None:
            problems.append(
                f"{where}: attack/{i}/technique: not in ATT&CK v{ATTACK_VERSION} "
                f"or ATLAS {ATLAS_VERSION}"
            )
            continue
        if technique in cat.with_subtechniques:
            problems.append(
                f"{where}: attack/{i}/technique: has sub-techniques; use the specific one"
            )
        if tactic not in cat.tactics:
            problems.append(f"{where}: attack/{i}/tactic: not in the pinned releases")
        elif tactic not in tactics:
            problems.append(f"{where}: attack/{i}/tactic: not a tactic of this technique")
    return problems


def _predicates(conditions: list[Any], at: str) -> Iterator[tuple[str, dict[str, Any]]]:
    for i, cond in enumerate(conditions):
        group = next((g for g in ("any", "all", "none") if g in cond), None)
        if group is None:
            yield f"{at}/{i}", cond
        else:
            yield from _predicates(cond[group], f"{at}/{i}/{group}")


def _fits(op: str, value: object, kind: str | None) -> bool:
    """Whether an operator (and its value) fits an attribute of this OCSF type."""
    if op == "exists" or kind is None:  # unmapped.* is untyped until the event says otherwise
        return True
    base = "string_t" if kind == "ip_t" and op != "cidr" else kind
    if base not in OP_TYPES[op]:
        return False
    if op in {"equals", "in"}:
        values = value if isinstance(value, list) else [value]
        want: type = bool if base == "boolean_t" else int if base in INTEGER_TYPES else str
        return all(type(v) is want for v in values)
    return True


def _field_kind(cls: OcsfClass, path: str) -> tuple[bool, str | None]:
    """(known, type); unmapped.<path> is known and untyped."""
    if path.startswith("unmapped."):
        return True, None
    kind = cls.resolve(path)
    return kind is not None, kind


def check_ocsf(rules: Mapping[str, Rule], where: Mapping[str, str], cat: Catalogues) -> list[str]:
    problems: list[str] = []
    for rule_id, rule in sorted(rules.items()):
        at = where[rule_id]
        if "match" in rule:
            problems += _check_match(rule["match"], at, cat)
        for i, path in enumerate(rule.get("atomic", {}).get("fields", [])):
            if not any(_field_kind(c, path)[0] for c in cat.classes.values()):
                problems.append(f"{at}: atomic/fields/{i}: not an attribute of any OCSF class")
        sequence = rule.get("sequence")
        if sequence is None:
            continue
        for i, step in enumerate(sequence["steps"]):
            target = rules.get(step["ref"])
            cls = (
                cat.classes.get(target["match"]["class"]) if target and "match" in target else None
            )
            if cls is not None and not _field_kind(cls, sequence["key"])[0]:
                problems.append(f"{at}: sequence/key: not an attribute of step {i}'s class")
    return problems


def _check_match(match: dict[str, Any], at: str, cat: Catalogues) -> list[str]:
    cls = cat.classes.get(match["class"])
    if cls is None:
        return [f"{at}: match/class: not an OCSF {OCSF_VERSION} class"]
    problems = [
        f"{at}: match/activity/{i}: not an activity of the class"
        for i, name in enumerate(match.get("activity", []))
        if name not in cls.activities
    ]
    for group in ("all", "any", "none"):
        for loc, pred in _predicates(match.get(group, []), f"match/{group}"):
            known, kind = _field_kind(cls, pred["field"])
            if not known:
                problems.append(f"{at}: {loc}/field: not an attribute of the class")
            elif kind == "object" and pred["op"] != "exists":
                problems.append(f"{at}: {loc}/op: an object attribute takes only exists")
            elif not _fits(pred["op"], pred.get("value"), kind):
                problems.append(f"{at}: {loc}/op: does not fit the attribute's type")
    return problems


# --- version lock -------------------------------------------------------------------------------
def canonical(rule: Rule) -> bytes:
    """Canonical JSON: keys sorted, no insignificant whitespace, UTF-8 (not ASCII-escaped)."""
    text = json.dumps(rule, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def digest(rule: Rule) -> str:
    return hashlib.sha256(canonical(rule)).hexdigest()


@dataclass(frozen=True)
class Lock:
    """A parsed lock: `id version sha256` entries and `id retired` tombstones."""

    entries: Mapping[str, tuple[int, str]]
    retired: frozenset[str]


@dataclass(frozen=True)
class Baseline:
    """The lock at the merge-base with the base ref, read from git; lock None = no library there."""

    ref: str
    commit: str  # abbreviated merge-base commit
    lock: Lock | None


def parse_lock(text: str) -> tuple[Lock, list[str]]:
    """A lock and the problems in its syntax. Ids are checked against RULE_ID, so safe to print."""
    entries: dict[str, tuple[int, str]] = {}
    retired: set[str] = set()
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        entry = (
            len(parts) == 3  # noqa: PLR2004 - id version sha256
            and parts[1].isdigit()
            and int(parts[1]) >= 1
            and SHA256.match(parts[2]) is not None
        )
        tombstone = len(parts) == 2 and parts[1] == "retired"  # noqa: PLR2004 - id retired
        if not RULE_ID.match(parts[0]) or not (entry or tombstone):
            problems.append(f"{LOCK_NAME}:{number}: expected `id version sha256` or `id retired`")
        elif parts[0] in entries or parts[0] in retired:
            problems.append(f"{LOCK_NAME}:{number}: duplicate id")
        elif entry:
            entries[parts[0]] = (int(parts[1]), parts[2])
        else:
            retired.add(parts[0])
    return Lock(entries, frozenset(retired)), problems


def render_lock(rules: Mapping[str, Rule], retired: frozenset[str] = frozenset()) -> str:
    lines = {i: f"{i} {rules[i]['version']} {digest(rules[i])}\n" for i in rules}
    lines |= {i: f"{i} retired\n" for i in retired}
    return LOCK_HEADER + "".join(lines[i] for i in sorted(lines))


def version_problems(
    rules: Mapping[str, Rule], where: Mapping[str, str], locked: Mapping[str, tuple[int, str]]
) -> list[str]:
    """Rules whose hash changed without a version increase, or whose version moved alone."""
    problems: list[str] = []
    for rule_id, rule in sorted(rules.items()):
        if rule_id not in locked:
            continue
        version, sha = locked[rule_id]
        if digest(rule) == sha:
            continue
        if rule["version"] < version:
            problems.append(f"{where[rule_id]}: version went down")
        elif rule["version"] == version:
            problems.append(f"{where[rule_id]}: changed without a version bump")
        elif digest({**rule, "version": version}) == sha:
            problems.append(f"{where[rule_id]}: version bumped without a logic change")
    return problems


def history_problems(
    rules: Mapping[str, Rule], where: Mapping[str, str], lock: Lock, against: Lock
) -> list[str]:
    """What the lock `against` (the baseline, or failing that the lock itself) allows next."""
    problems = version_problems(rules, where, against.entries)
    for rule_id in sorted(set(against.entries) - set(rules) - lock.retired):
        problems.append(f"{rule_id}: removed without a tombstone in {LOCK_NAME}")
    for rule_id in sorted(against.retired):
        if rule_id in rules:
            problems.append(f"{where[rule_id]}: retired id comes back")
        if rule_id not in lock.retired:
            problems.append(f"{rule_id}: tombstone removed from {LOCK_NAME}")
    return problems


def check_lock(
    library: Path, rules: Mapping[str, Rule], where: Mapping[str, str], baseline: Baseline | None
) -> tuple[list[str], str]:
    """Lock problems, and a note naming the baseline the history was checked against."""
    path = library / LOCK_NAME
    if not path.is_file():
        return [f"fingerprints/{LOCK_NAME}: missing; run check_rules.py --write-lock"], ""
    lock, problems = parse_lock(path.read_text(encoding="utf-8"))
    if problems:
        return problems, ""
    problems += [f"{where[i]}: retired id comes back" for i in sorted(lock.retired & set(rules))]
    if baseline is not None and baseline.lock is not None:
        note = f"lock baseline {baseline.ref} at {baseline.commit}"
        problems += history_problems(rules, where, lock, baseline.lock)
    else:
        note = (
            f"no lock baseline: {baseline.ref} has no {LOCK_NAME} at the merge-base "
            f"{baseline.commit}; history checked against the work tree's lock only"
            if baseline is not None
            else "no lock baseline given; history checked against the work tree's lock only"
        )
        problems += history_problems(rules, where, lock, lock)
    if not problems and lock.entries != {i: (r["version"], digest(r)) for i, r in rules.items()}:
        problems.append(f"fingerprints/{LOCK_NAME}: out of date; run check_rules.py --write-lock")
    return problems, note


# The base ref is passed to git as an argument; it may not look like an option.
BASE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@^~{}-]*$")
GIT_TIMEOUT_SECS = 30


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv; the ref is checked against BASE_REF
        ["git", "-C", str(root), *args],  # noqa: S607 - git from PATH, as verify.sh uses it
        capture_output=True,
        text=True,
        check=False,
        timeout=GIT_TIMEOUT_SECS,
    )


class _GitError(Exception):
    """A git command exited non-zero."""


def _git_out(root: Path, *args: str) -> str:
    run = _git(root, *args)
    if run.returncode != 0:
        raise _GitError
    return run.stdout


def load_baseline(root: Path, ref: str) -> tuple[Baseline | None, list[str]]:
    """The lock at merge-base(HEAD, ref), from git objects: never a file the change can edit."""
    if not BASE_REF.match(ref) or ".." in ref:
        return None, ["--base: not a plain git ref"]
    try:
        commit = _git_out(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").strip()
        merge_base = _git_out(root, "merge-base", "HEAD", commit).strip()
        short = _git_out(root, "rev-parse", "--short", merge_base).strip()
        blob = f"{merge_base}:fingerprints/{LOCK_NAME}"
        if _git(root, "cat-file", "-e", blob).returncode != 0:
            return Baseline(ref, short, None), []
        text = _git_out(root, "show", blob)
    except (_GitError, OSError, subprocess.TimeoutExpired):
        return None, [
            f"--base {ref}: no lock baseline could be read at its merge-base with HEAD; "
            "fetch the ref (git fetch origin develop) or pass --base"
        ]
    lock, problems = parse_lock(text)
    if problems:
        return None, [f"{LOCK_NAME} at the merge-base with {ref}: {p}" for p in problems]
    return Baseline(ref, short, lock), []


# --- coverage -----------------------------------------------------------------------------------
LOOK_ALIKES_FOR_CRITICAL = 3  # evals.md: at least three benign look-alikes for a Critical rule
EventTest = Callable[[Mapping[str, Any]], str | None]  # None when the event fits, else why not


@dataclass(frozen=True)
class _Scenario:
    events: Mapping[str, Mapping[str, Any]]  # by metadata.uid
    # Events the committed scenario.json expects in an attack (event_refs, and raw_refs resolved
    # through metadata.original_event_uid); None when scenario.json cannot be read.
    expected: frozenset[str] | None


def _load_scenario(scenarios: Path, name: str) -> _Scenario | None:
    try:
        lines = (scenarios / name / "events.ndjson").read_text(encoding="utf-8").splitlines()
        loaded = [json.loads(line) for line in lines if line.strip()]
        events = {str(e["metadata"]["uid"]): e for e in loaded}
    except (OSError, ValueError, KeyError, TypeError):
        return None
    try:
        truth = json.loads((scenarios / name / "scenario.json").read_text(encoding="utf-8"))
        incidents = truth["expected_incidents"]
        refs = {str(r) for i in incidents for r in i.get("event_refs") or []}
        raws = {str(r) for i in incidents for r in i.get("raw_refs") or []}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return _Scenario(events, None)
    by_raw = {
        uid
        for uid, e in events.items()
        if isinstance(e.get("metadata"), dict) and e["metadata"].get("original_event_uid") in raws
    }
    return _Scenario(events, frozenset(refs | by_raw))


def _get(event: Mapping[str, Any], path: str) -> object:
    node: object = event
    for part in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def _of_kind(match: Mapping[str, Any], cat: Catalogues) -> Callable[[Mapping[str, Any]], bool]:
    """Whether an event is of a behavioural match's class and (if named) activities."""
    cls = cat.classes.get(match["class"])
    named = match.get("activity", [])
    ids = {cls.activity_ids[a] for a in named if a in cls.activity_ids} if cls else set()

    def fits(event: Mapping[str, Any]) -> bool:
        return (
            cls is not None
            and event.get("class_uid") == cls.uid
            and (not named or event.get("activity_id") in ids)
        )

    return fits


def _event_test(rule: Rule, rules: Mapping[str, Rule], cat: Catalogues) -> EventTest:
    """What makes an event a fair true positive or true negative for this rule (H4)."""
    if "match" in rule:
        fits = _of_kind(rule["match"], cat)
        return lambda e: None if fits(e) else "not of the rule's class and activity"
    if "sequence" in rule:
        steps = [rules.get(s["ref"]) for s in rule["sequence"]["steps"]]
        tests = [_of_kind(s["match"], cat) for s in steps if s is not None and "match" in s]
        return lambda e: (
            None if any(t(e) for t in tests) else "not of any step's class and activity"
        )
    if "atomic" in rule:
        fields = rule["atomic"]["fields"]
        return lambda e: (
            None
            if any(_get(e, f) is not None for f in fields)
            else "carries none of the rule's atomic fields"
        )
    return lambda _e: None


def _check_links(
    links: object,
    at: str,
    scenarios: Path,
    cache: dict[str, _Scenario | None],
    test: EventTest,
    *,
    negative: bool,
) -> tuple[list[str], set[tuple[str, str]]]:
    """Problems in a list of {scenario, events} links, and the (scenario, event) pairs."""
    if not isinstance(links, list):
        return [f"{at}: must be a list"], set()
    problems: list[str] = []
    pairs: set[tuple[str, str]] = set()
    for i, link in enumerate(links):
        loc = f"{at}/{i}"
        if not isinstance(link, dict) or set(link) != {"scenario", "events"}:
            problems.append(f"{loc}: must be exactly {{scenario, events}}")
            continue
        name, events = link["scenario"], link["events"]
        if not isinstance(name, str) or not SCENARIO_NAME.match(name):
            problems.append(f"{loc}/scenario: not a scenario directory name")
            continue
        if not isinstance(events, list) or not events:
            problems.append(f"{loc}/events: must be a non-empty list")
            continue
        if name not in cache:
            cache[name] = _load_scenario(scenarios, name)
        scenario = cache[name]
        if scenario is None:
            problems.append(f"{loc}/scenario: no readable events.ndjson in that scenario")
            continue
        if negative and scenario.expected is None:
            problems.append(f"{loc}/scenario: no readable scenario.json to check negatives against")
            continue
        for j, event in enumerate(events):
            why = _claim_problem(scenario, event, test, negative=negative)
            if why is None:
                pairs.add((name, str(event)))
            else:
                problems.append(f"{loc}/events/{j}: {why}")
    return problems, pairs


def _claim_problem(
    scenario: _Scenario, event: object, test: EventTest, *, negative: bool
) -> str | None:
    """Why one linked event cannot back the claim, or None when it can."""
    found = scenario.events.get(event) if isinstance(event, str) else None
    if found is None or not EVENT_ID.match(str(event)):
        return "not an event of the scenario"
    why = test(found)
    if why is not None:
        return why
    if negative and scenario.expected is not None and event in scenario.expected:
        return "an expected attack event, not a true negative"
    return None


def check_coverage(
    library: Path,
    scenarios: Path,
    rules: Mapping[str, Rule],
    where: Mapping[str, str],
    cat: Catalogues,
) -> tuple[list[str], list[str]]:
    """Coverage problems, and the ids of rules that declare a coverage gap."""
    path = library / COVERAGE_NAME
    name = f"fingerprints/{COVERAGE_NAME}"
    if not path.is_file():
        return ([f"{name}: missing"] if rules else []), []
    try:
        doc = strict_loads(path.read_text(encoding="utf-8"))
    except StrictJsonError as error:
        return [f"{name}: not valid JSON ({error})"], []
    except (ValueError, UnicodeDecodeError):
        return [f"{name}: not valid JSON"], []
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), dict):
        return [f"{name}: expected an object with a `rules` object"], []
    entries: dict[str, Any] = doc["rules"]
    # Unknown keys are counted, not echoed: they come from no validated rule file.
    unknown = len(set(entries) - set(rules))
    problems = [f"{name}: {unknown} entr(ies) under rules name no valid rule"] if unknown else []
    problems += [f"{where[i]}: no entry in {name}" for i in sorted(set(rules) - set(entries))]
    gaps: list[str] = []
    cache: dict[str, _Scenario | None] = {}
    for rule_id in sorted(set(entries) & set(rules)):
        entry, at = entries[rule_id], f"{name}: rules/{rule_id}"
        if not isinstance(entry, dict) or not set(entry) <= {
            "true_positive",
            "true_negative",
            "gap",
        }:
            problems.append(f"{at}: keys are true_positive, true_negative and gap")
            continue
        test = _event_test(rules[rule_id], rules, cat)
        found, tp = _check_links(
            entry.get("true_positive"),
            f"{at}/true_positive",
            scenarios,
            cache,
            test,
            negative=False,
        )
        problems += found
        found, tn = _check_links(
            entry.get("true_negative"), f"{at}/true_negative", scenarios, cache, test, negative=True
        )
        problems += found
        if not entry.get("true_positive"):
            problems.append(f"{at}/true_positive: at least one true positive is required")
        if tp & tn:
            problems.append(f"{at}: an event is both a true positive and a true negative")
        gap = entry.get("gap")
        has_gap = isinstance(gap, str) and bool(gap.strip())
        if gap is not None and not has_gap:
            problems.append(f"{at}/gap: must say what is missing")
        if not entry.get("true_negative") and not has_gap:
            problems.append(f"{at}/true_negative: none, and no gap says why")
        if (
            rules[rule_id]["severity_floor"] == "critical"
            and len(tn) < LOOK_ALIKES_FOR_CRITICAL
            and not has_gap
        ):
            problems.append(
                f"{at}: a critical rule needs {LOOK_ALIKES_FOR_CRITICAL} benign look-alikes "
                f"({len(tn)} linked), and no gap says what is missing"
            )
        if has_gap:
            gaps.append(rule_id)
    return problems, gaps


def _scenario_names_in_rules(
    paths: Mapping[str, Path], scenarios: Path, where: Mapping[str, str]
) -> list[str]:
    """Runtime rule files must not name scenarios (evals.md: no revealing names in fingerprints)."""
    if not scenarios.is_dir():
        return []
    names = [p.name.lower() for p in scenarios.iterdir() if p.is_dir()]
    problems: list[str] = []
    for rule_id, path in sorted(paths.items()):
        text = path.read_text(encoding="utf-8").lower()
        if any(n in text for n in names):
            problems.append(f"{where[rule_id]}: names a scenario")
    return problems


# --- the library --------------------------------------------------------------------------------
@dataclass
class Result:
    problems: list[str]
    note: str
    rules: dict[str, Rule]
    where: dict[str, str]  # id -> the rule file as printed (escaped unless plain, L13)
    paths: dict[str, Path] = field(default_factory=dict)  # id -> the rule file


def load_library(library: Path) -> Result:
    """Per-file checks; the valid rules by id, and where each lives."""
    if not library.is_dir():
        return Result([], "no fingerprint library yet (plan 0007 P0); nothing to check", {}, {})
    rules_dir = library / "rules"
    files = sorted(p for p in rules_dir.rglob("*") if p.is_file()) if rules_dir.is_dir() else []
    schema_path = library / "rule.schema.json"
    schema_rel = schema_path.relative_to(library.parent)
    if not schema_path.is_file():
        if files:
            return Result([f"{schema_rel}: missing, but rules exist"], "", {}, {})
        return Result([], "fingerprint library has no rules yet", {}, {})
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except (ValueError, SchemaError):
        return Result([f"{schema_rel}: not a valid JSON Schema 2020-12"], "", {}, {})
    validator = Draft202012Validator(schema)
    result = Result([], f"{len(files)} rules checked", {}, {})
    for path in files:
        found, rule = _check_rule(path, rules_dir, validator)
        result.problems.extend(found)
        if rule is None:
            continue
        rel = _show(path.relative_to(library.parent))
        if rule["id"] in result.rules:
            result.problems.append(f"{rel}: duplicate id (also {result.where[rule['id']]})")
        else:
            result.rules[rule["id"]] = rule
            result.where[rule["id"]] = rel
            result.paths[rule["id"]] = path
    return result


def check(
    library: Path, *, catalogues: Catalogues, scenarios: Path, baseline: Baseline | None
) -> tuple[list[str], str]:
    """The problems in a fingerprint library, and a one-line note on what was checked."""
    result = load_library(library)
    rules, where = result.rules, result.where
    problems = result.problems
    if not rules:
        return problems, result.note
    problems += check_references(rules, where)
    for rule_id, rule in sorted(rules.items()):
        problems += check_attack(rule, where[rule_id], catalogues)
    problems += check_ocsf(rules, where, catalogues)
    found, lock_note = check_lock(library, rules, where, baseline)
    problems += found
    found, gaps = check_coverage(library, scenarios, rules, where, catalogues)
    problems += found
    problems += _scenario_names_in_rules(result.paths, scenarios, where)
    note = "; ".join(n for n in (result.note, lock_note) if n)
    if gaps:
        note += f"; {len(gaps)} with a coverage gap: {', '.join(gaps)}"
    return problems, note


def write_lock(library: Path, *, baseline: Baseline | None) -> list[str]:
    """Rewrite the lock, tombstoning removed rules.

    Refuses on an invalid rule, a malformed lock, a retired id that comes back, or a version
    change that the baseline lock (else the current lock) does not allow.
    """
    result = load_library(library)
    if result.problems:
        return result.problems
    rules, where = result.rules, result.where
    path = library / LOCK_NAME
    current, problems = (
        parse_lock(path.read_text(encoding="utf-8"))
        if path.is_file()
        else (Lock({}, frozenset()), [])
    )
    if problems:
        return problems
    against = baseline.lock if baseline is not None and baseline.lock is not None else current
    retired = (
        current.retired
        | against.retired
        | (set(current.entries) | set(against.entries)) - set(rules)
    )
    problems = [f"{where[i]}: retired id comes back" for i in sorted(retired & set(rules))]
    problems += version_problems(rules, where, against.entries)
    if not problems:
        path.write_text(render_lock(rules, frozenset(retired)), encoding="utf-8")
    return problems


# --- pinned catalogues --------------------------------------------------------------------------
def _attack(path: Path) -> tuple[dict[str, frozenset[str]], set[str]]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    live = [
        o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")
    ]

    def external_id(obj: dict[str, Any]) -> str | None:
        refs = obj.get("external_references", [])
        return next(
            (r["external_id"] for r in refs if r.get("source_name") == "mitre-attack"), None
        )

    by_short = {
        o["x_mitre_shortname"]: external_id(o) for o in live if o.get("type") == "x-mitre-tactic"
    }
    techniques: dict[str, frozenset[str]] = {}
    for obj in live:
        tid = external_id(obj) if obj.get("type") == "attack-pattern" else None
        if tid is None:
            continue
        phases = obj.get("kill_chain_phases", [])
        techniques[tid] = frozenset(
            str(by_short[p["phase_name"]])
            for p in phases
            if p.get("kill_chain_name") == "mitre-attack" and by_short.get(p["phase_name"])
        )
    return techniques, {str(t) for t in by_short.values() if t}


def _atlas(path: Path) -> tuple[dict[str, frozenset[str]], set[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    relationships: dict[str, Any] = data.get("relationships", {})

    def achieves(tid: str) -> frozenset[str]:
        base = ".".join(tid.split(".")[:2])  # sub-techniques inherit their parent's tactics
        return frozenset(r["target"] for r in relationships.get(base, {}).get("achieves", []))

    return {tid: achieves(tid) for tid in data["techniques"]}, set(data["tactics"])


def _ocsf_classes(root: Path, ocsf_dir: Path) -> dict[str, OcsfClass]:
    """OCSF classes through the canonical model's own resolver (scripts/check_ocsf_profile.py)."""
    spec = importlib.util.spec_from_file_location(
        "check_ocsf_profile", root / "scripts/check_ocsf_profile.py"
    )
    if spec is None or spec.loader is None:
        raise OSError("scripts/check_ocsf_profile.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ocsf: Any = module.Ocsf(ocsf_dir)

    def base(kind: str) -> str:
        if kind == "ip_t":
            return kind
        seen = 0
        while ocsf.types.get(kind, {}).get("type") and seen < 8:  # noqa: PLR2004 - type depth
            kind, seen = ocsf.types[kind]["type"], seen + 1
        return kind

    def resolver(name: str) -> Callable[[str], str | None]:
        def resolve(path: str) -> str | None:
            attrs: dict[str, Any] = ocsf.event(name)
            parts = path.split(".")
            for i, part in enumerate(parts):
                attr = attrs.get(part)
                if attr is None:
                    return None
                obj = attr.get("object_type") or (
                    attr["type"] if attr.get("type") in ocsf.raw_objects else None
                )
                if i == len(parts) - 1:
                    return "object" if obj else base(str(attr.get("type")))
                if obj is None:
                    return None
                attrs = ocsf.obj(obj)
            return None

        return resolve

    def snake(caption: str) -> str:
        return re.sub(r"[^a-z0-9]+", "_", caption.lower()).strip("_")

    classes: dict[str, OcsfClass] = {}
    for name in ocsf.class_by_uid().values():
        enum = ocsf.event(name).get("activity_id", {}).get("enum", {})
        acts = {snake(v["caption"]): int(k) for k, v in enum.items()} | {"unknown": 0, "other": 99}
        classes[name] = OcsfClass(int(ocsf.class_uid(name)), acts, resolver(name))
    return classes


def load_catalogues(root: Path) -> tuple[Catalogues | None, list[str]]:
    cache = root / ".cache"
    paths = {
        "ATT&CK": (
            cache / "attack" / f"enterprise-attack-{ATTACK_VERSION}.json",
            "fetch-attack.sh",
        ),
        "ATLAS": (cache / "atlas" / f"ATLAS-{ATLAS_VERSION}.json", "fetch-atlas.sh"),
        "OCSF": (cache / "ocsf" / OCSF_VERSION / "version.json", "fetch-ocsf.sh"),
    }
    missing = [
        f"{n}: pinned release missing; run scripts/{s}"
        for n, (p, s) in paths.items()
        if not p.is_file()
    ]
    if missing:
        return None, missing
    try:
        attack, attack_tactics = _attack(paths["ATT&CK"][0])
        atlas, atlas_tactics = _atlas(paths["ATLAS"][0])
        classes = _ocsf_classes(ROOT, cache / "ocsf" / OCSF_VERSION)
    except (OSError, ValueError, KeyError, TypeError) as error:
        return None, [f"pinned catalogues unreadable ({type(error).__name__})"]
    tactics_of = {**attack, **atlas}
    parents = {t.split(".")[0] for t in attack if "." in t} | {
        ".".join(t.split(".")[:2])
        for t in atlas
        if t.count(".") == 2  # noqa: PLR2004
    }
    return (
        Catalogues(
            tactics_of, frozenset(attack_tactics | atlas_tactics), frozenset(parents), classes
        ),
        [],
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the fingerprint library.")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--write-lock", action="store_true", help="rewrite fingerprints.lock")
    parser.add_argument(
        "--base",
        default="origin/develop",
        help="ref whose merge-base with HEAD holds the baseline lock (default: origin/develop)",
    )
    args = parser.parse_args(argv)
    library = args.root / "fingerprints"
    baseline, problems = load_baseline(args.root, args.base)
    note = ""
    if baseline is None:
        pass
    elif args.write_lock:
        problems = write_lock(library, baseline=baseline)
        note = f"wrote fingerprints/{LOCK_NAME}"
    elif not (loaded := load_library(library)).rules:
        # No rules: still refuse a library deleted without tombstones.
        problems, note = loaded.problems, loaded.note
        if baseline.lock is not None and (baseline.lock.entries or baseline.lock.retired):
            problems += check_lock(library, {}, {}, baseline)[0]
    else:
        catalogues, problems = load_catalogues(args.root)
        if catalogues is not None:
            problems, note = check(
                library, catalogues=catalogues, scenarios=args.root / SCENARIOS, baseline=baseline
            )
    for problem in problems:
        sys.stderr.write(problem + "\n")
    if problems:
        return 1
    sys.stdout.write(note + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
