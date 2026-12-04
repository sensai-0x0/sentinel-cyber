"""The fingerprints gate: schema, references, pinned catalogues, version lock and coverage."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_rules as cr

REPO = Path(__file__).resolve().parents[3]
SCHEMA = REPO / "fingerprints" / "rule.schema.json"
SCENARIO = "demo-scenario"
EVT_TP = "evt--00000000-0000-5000-8000-000000000001"  # process open
EVT_TN = "evt--00000000-0000-5000-8000-000000000002"  # process open
EVT_LAUNCH = "evt--00000000-0000-5000-8000-000000000003"  # process launch
EVT_AUTH_TP = "evt--00000000-0000-5000-8000-000000000004"  # logon
EVT_AUTH_TN = "evt--00000000-0000-5000-8000-000000000005"  # logon
EVT_NET_TP = "evt--00000000-0000-5000-8000-000000000006"  # network open, with dst_endpoint.ip
EVT_NET_TN = "evt--00000000-0000-5000-8000-000000000007"  # network open, with dst_endpoint.ip
EVT_NET_BARE = "evt--00000000-0000-5000-8000-000000000008"  # network open, no IP
EVT_ATTACK = "evt--00000000-0000-5000-8000-000000000009"  # process open, an expected event
EVT_ATTACK_RAW = "evt--00000000-0000-5000-8000-00000000000a"  # process open, expected by raw ref
EVT_OPEN_2 = "evt--00000000-0000-5000-8000-00000000000b"  # process open
EVT_OPEN_3 = "evt--00000000-0000-5000-8000-00000000000c"  # process open
RAW_REF = "log--00000000-0000-5000-8000-00000000000a"
OPEN, LAUNCH, LOGON, NET = (1007, 3), (1007, 1), (3002, 1), (4001, 1)
EVENTS: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {
    EVT_TP: (OPEN, {}),
    EVT_TN: (OPEN, {}),
    EVT_LAUNCH: (LAUNCH, {}),
    EVT_AUTH_TP: (LOGON, {}),
    EVT_AUTH_TN: (LOGON, {}),
    EVT_NET_TP: (NET, {"dst_endpoint": {"ip": "203.0.113.5"}}),
    EVT_NET_TN: (NET, {"dst_endpoint": {"ip": "198.51.100.7"}}),
    EVT_NET_BARE: (NET, {"dst_endpoint": {"port": 443}}),
    EVT_ATTACK: (OPEN, {}),
    EVT_ATTACK_RAW: (OPEN, {"metadata": {"original_event_uid": RAW_REF}}),
    EVT_OPEN_2: (OPEN, {}),
    EVT_OPEN_3: (OPEN, {}),
}

TYPES = {
    "process_activity": {
        "process": "object",
        "process.file.name": "string_t",
        "process.cmd_line": "string_t",
        "actual_permissions": "integer_t",
        "device.hostname": "string_t",
    },
    "network_activity": {"dst_endpoint.ip": "ip_t", "device.hostname": "string_t"},
    "authentication": {
        "logon_type_id": "integer_t",
        "is_remote": "boolean_t",
        "user.name": "string_t",
        "device.hostname": "string_t",
    },
}


UIDS = {"process_activity": 1007, "network_activity": 4001, "authentication": 3002}


def _class(name: str, activities: dict[str, int]) -> cr.OcsfClass:
    return cr.OcsfClass(UIDS[name], activities | {"unknown": 0, "other": 99}, TYPES[name].get)


FAKE = cr.Catalogues(
    tactics_of={
        "T1003": frozenset({"TA0006"}),
        "T1003.001": frozenset({"TA0006"}),
        "T1021.002": frozenset({"TA0008"}),
        "T1105": frozenset({"TA0011"}),
        "AML.T0051.001": frozenset({"AML.TA0005"}),
    },
    tactics=frozenset({"TA0006", "TA0008", "TA0011", "AML.TA0005"}),
    with_subtechniques=frozenset({"T1003"}),
    classes={
        "process_activity": _class("process_activity", {"launch": 1, "open": 3}),
        "network_activity": _class("network_activity", {"open": 1}),
        "authentication": _class("authentication", {"logon": 1}),
    },
)


def _base(rule_id: str, layer: str) -> dict[str, Any]:
    return {
        "id": rule_id,
        "version": 1,
        "layer": layer,
        "title": "A title",
        "description": "A description.",
        "attack": [{"technique": "T1003.001", "tactic": "TA0006"}],
        "confidence": 50,
        "severity_floor": "medium",
        "references": ["https://attack.mitre.org/techniques/T1003/001"],
    }


def _behavioural(rule_id: str, **over: Any) -> dict[str, Any]:
    rule = _base(rule_id, "behavioural")
    rule["match"] = {
        "class": "process_activity",
        "activity": ["open"],
        "all": [
            {"field": "process.file.name", "op": "equals_ci", "value": "lsass.exe"},
            {"field": "actual_permissions", "op": "mask_all", "value": 16},
        ],
    }
    rule["step_only"] = False
    rule.update(over)
    return rule


def _rules() -> dict[str, dict[str, Any]]:
    """A small valid library: behavioural, step-only steps, a sequence and an atomic rule."""
    step_a = _behavioural("fp-step-a", step_only=True)
    step_b = _behavioural(
        "fp-step-b",
        step_only=True,
        attack=[{"technique": "T1021.002", "tactic": "TA0008"}],
        match={
            "class": "authentication",
            "activity": ["logon"],
            "all": [{"field": "logon_type_id", "op": "equals", "value": 3}],
            "none": [{"any": [{"field": "user.name", "op": "ends_with_ci", "value": "$"}]}],
        },
    )
    sequence = _base("fp-seq", "sequence")
    sequence["sequence"] = {
        "key": "device.hostname",
        "window_secs": 900,
        "order": "strict",
        "steps": [{"ref": "fp-step-a"}, {"ref": "fp-step-b"}],
    }
    atomic = _base("fp-atomic", "atomic")
    atomic["attack"] = [{"technique": "T1105", "tactic": "TA0011"}]
    atomic["atomic"] = {"fields": ["dst_endpoint.ip"], "indicator_types": ["ipv4-addr"]}
    return {
        "behavioural/fp-cred-a.json": _behavioural("fp-cred-a"),
        "behavioural/fp-step-a.json": step_a,
        "behavioural/fp-step-b.json": step_b,
        "sequence/fp-seq.json": sequence,
        "atomic/fp-atomic.json": atomic,
    }


def _link(*events: str) -> list[dict[str, Any]]:
    return [{"scenario": SCENARIO, "events": list(events)}]


# Default links per kind of rule: events of the rule's own class and activity.
LINKS = {
    "process_activity": (_link(EVT_TP), _link(EVT_TN)),
    "authentication": (_link(EVT_AUTH_TP), _link(EVT_AUTH_TN)),
    "network_activity": (_link(EVT_NET_TP), _link(EVT_NET_TN)),
    "sequence": (_link(EVT_TP, EVT_AUTH_TP), _link(EVT_AUTH_TN)),
}
KIND = {"fp-step-b": "authentication", "fp-atomic": "network_activity", "fp-seq": "sequence"}


def _kind(body: object) -> str:
    if not isinstance(body, dict):
        return "process_activity"
    if body.get("layer") in {"sequence", "atomic"}:
        return "sequence" if body["layer"] == "sequence" else "network_activity"
    match = body.get("match")
    return str(match.get("class")) if isinstance(match, dict) else "process_activity"


def _entry(kind: str) -> dict[str, Any]:
    tp, tn = LINKS.get(kind, LINKS["process_activity"])
    return {"true_positive": tp, "true_negative": tn}


def _coverage(rule_ids: list[str]) -> dict[str, Any]:
    return {"rules": {i: _entry(KIND.get(i, "process_activity")) for i in rule_ids}}


def _coverage_of(rules: dict[str, Any]) -> dict[str, Any]:
    bodies = [b for b in rules.values() if isinstance(b, dict) and "id" in b]
    return {"rules": {b["id"]: _entry(_kind(b)) for b in bodies}}


def _write_scenario(root: Path) -> None:
    scenario = root / "scenarios" / SCENARIO
    scenario.mkdir(parents=True)
    lines = []
    for uid, ((class_uid, activity_id), extra) in EVENTS.items():
        event = {"class_uid": class_uid, "activity_id": activity_id, **extra}
        event["metadata"] = {"uid": uid, **extra.get("metadata", {})}
        lines.append(json.dumps(event))
    (scenario / "events.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")
    truth = {
        "expected_incidents": [{"event_refs": [EVT_ATTACK], "raw_refs": [RAW_REF]}],
        "benign_refs": [EVT_TN],
    }
    (scenario / "scenario.json").write_text(json.dumps(truth), encoding="utf-8")


def _library(
    root: Path,
    rules: dict[str, Any] | None = None,
    *,
    schema: bool = True,
    lock: bool = True,
    coverage: dict[str, Any] | None = None,
) -> Path:
    rules = _rules() if rules is None else rules
    lib = root / "fingerprints"
    (lib / "rules").mkdir(parents=True)
    if schema:
        (lib / "rule.schema.json").write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
    for rel, body in rules.items():
        path = lib / "rules" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    if lock and schema:
        cr.write_lock(
            lib, baseline=None
        )  # refused for invalid fixtures; those tests assert on their own problems
    cov = _coverage_of(rules) if coverage is None else coverage
    (lib / "coverage.json").write_text(json.dumps(cov), encoding="utf-8")
    _write_scenario(root)
    return lib


def _check(lib: Path) -> tuple[list[str], str]:
    return cr.check(lib, catalogues=FAKE, scenarios=lib.parent / "scenarios", baseline=None)


def _problems_for(tmp_path: Path, rel: str, rule: dict[str, Any]) -> list[str]:
    rules = _rules()
    rules[rel] = rule
    return _check(_library(tmp_path, rules))[0]


# --- the library as a whole ---------------------------------------------------------------------
def test_no_library_yet_passes_and_says_so(tmp_path: Path) -> None:
    problems, note = _check(tmp_path / "fingerprints")
    assert problems == []
    assert "no fingerprint library" in note


def test_valid_library_passes(tmp_path: Path) -> None:
    problems, note = _check(_library(tmp_path))
    assert problems == []
    assert "5 rules" in note


def test_rules_without_a_schema_fail(tmp_path: Path) -> None:
    lib = _library(tmp_path, {"atomic/fp-a.json": {"id": "fp-a", "layer": "atomic"}}, schema=False)
    assert _check(lib)[0]


# --- per-file and schema checks -----------------------------------------------------------------
@pytest.mark.parametrize(
    ("rel", "body", "expected"),
    [
        ("behavioural/fp-x.json", {**_behavioural("fp-x"), "extra": 1}, "schema"),
        ("behavioural/fp-x.json", _behavioural("fp-y"), "file name"),
        ("atomic/fp-x.json", _behavioural("fp-x"), "directory"),
        ("atomic/fp-x.json", "{not json", "not valid JSON"),
        ("atomic/fp-x.json", [1], "schema"),
        ("fp-x.json", _behavioural("fp-x"), "rules/<layer>/<id>.json"),
        ("atomic/fp-x.yaml", "id: fp-x", "only .json"),
    ],
)
def test_bad_rule_files_fail(tmp_path: Path, rel: str, body: Any, expected: str) -> None:
    rules = _rules()
    rules[rel] = body
    problems, _ = _check(_library(tmp_path, rules))
    assert any(expected in p for p in problems), problems


def _mutate(path: str, value: Any) -> dict[str, Any]:
    """A copy of a valid behavioural rule with one key (a/b/0/c) set, or deleted if value is ..."""
    rule = copy.deepcopy(_behavioural("fp-x"))
    *parents, last = path.split("/")
    node: Any = rule
    for part in parents:
        node = node[int(part)] if isinstance(node, list) else node[part]
    key: Any = int(last) if isinstance(node, list) else last
    if value is ...:
        del node[key]
    else:
        node[key] = value
    return rule


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("id", "fp-Bad_Id"),
        ("id", "x-cred"),
        ("version", 0),
        ("version", "1"),
        ("confidence", 101),
        ("confidence", -1),
        ("severity_floor", "severe"),
        ("attack", []),
        ("attack/0/tactic", ...),
        ("attack/0/technique", "T1003.1"),
        ("attack/0/tactic", "AML.TA0005"),
        ("attack/0/extra", 1),
        ("references", []),
        ("references/0", "http://insecure.example"),
        ("description", ""),
        ("match", ...),
        ("match/class", "Process Activity"),
        ("match/activity", []),
        ("match/all", []),
        ("match/extra", 1),
        ("match/all/0/op", "like"),
        ("match/all/0/value", ...),
        ("match/all/0/value", 3),
        ("match/all/1/value", "16"),
        ("match/all/1/value", 0),
        ("match/all/0/field", "Process.File"),
        ("match/all/1", {"field": "process", "op": "exists", "value": True}),
        ("match/all/1", {"any": []}),
        ("match/all/1", {"any": [{"field": "a", "op": "exists"}], "all": []}),
        ("match/all/1", {"field": "a", "op": "in_ci", "value": []}),
        ("match/all/1", {"field": "a", "op": "cidr", "value": "not-a-cidr"}),
        ("step_only", "yes"),
        ("sequence", {"key": "a", "window_secs": 1, "order": "any", "steps": []}),
    ],
)
def test_schema_refuses(tmp_path: Path, path: str, value: Any) -> None:
    problems = _problems_for(tmp_path, "behavioural/fp-x.json", _mutate(path, value))
    assert any("fp-x.json: schema" in p for p in problems), problems


def test_schema_refuses_layer_shapes(tmp_path: Path) -> None:
    atomic = _base("fp-x", "atomic") | {"match": _behavioural("fp-x")["match"]}
    seq_one = _base("fp-y", "sequence") | {
        "sequence": {"key": "a", "window_secs": 9, "order": "strict", "steps": [{"ref": "fp-a"}]}
    }
    stat_crit = _base("fp-z", "statistical") | {
        "severity_floor": "critical",
        "statistical": {"feature": "rare_parent", "threshold": 3},
    }
    step_seq = _base("fp-w", "atomic") | {
        "atomic": {"fields": ["a"], "indicator_types": ["ipv4-addr"]},
        "step_only": True,
    }
    rules = _rules() | {
        "atomic/fp-x.json": atomic,
        "sequence/fp-y.json": seq_one,
        "statistical/fp-z.json": stat_crit,
        "atomic/fp-w.json": step_seq,
    }
    problems, _ = _check(_library(tmp_path, rules))
    for name in ("fp-x", "fp-y", "fp-z", "fp-w"):
        assert any(f"{name}.json: schema" in p for p in problems), (name, problems)


def test_schema_accepts_atlas_and_nested_groups(tmp_path: Path) -> None:
    rule = _behavioural(
        "fp-x",
        attack=[{"technique": "AML.T0051.001", "tactic": "AML.TA0005"}],
        match={
            "class": "process_activity",
            "any": [
                {"all": [{"field": "process.cmd_line", "op": "contains_ci", "value": "x"}]},
                {"none": [{"field": "process", "op": "exists"}]},
                {"field": "unmapped.winlog.event_data.LogonId", "op": "equals", "value": "0x1"},
            ],
        },
    )
    problems = _problems_for(tmp_path, "behavioural/fp-x.json", rule)
    assert not any("fp-x" in p for p in problems), problems


def test_duplicate_ids_fail(tmp_path: Path) -> None:
    rules = _rules() | {"behavioural/x/fp-cred-a.json": _behavioural("fp-cred-a")}
    assert any("duplicate" in p for p in _check(_library(tmp_path, rules))[0])


def _rule_text(tmp_path: Path, text: str) -> list[str]:
    """The problems for a rule file with this exact text, after a version bump and a fresh lock."""
    lib = _library(tmp_path)
    path = lib / "rules" / "behavioural" / "fp-cred-a.json"
    path.write_text(text, encoding="utf-8")
    cr.write_lock(lib, baseline=None)
    return _check(lib)[0]


def test_duplicate_json_keys_fail(tmp_path: Path) -> None:
    """H2: json.loads keeps the last duplicate; a reviewer may read the first."""
    body = json.dumps(_behavioural("fp-cred-a", version=2))
    problems = _rule_text(tmp_path, body[:-1] + ', "confidence": 1}')
    assert any("fp-cred-a.json: not valid JSON (duplicate key)" in p for p in problems), problems


def test_nested_duplicate_json_keys_fail(tmp_path: Path) -> None:
    body = json.dumps(_behavioural("fp-cred-a", version=2))
    body = body.replace('"op": "equals_ci",', '"op": "equals_ci", "op": "exists",', 1)
    problems = _rule_text(tmp_path, body)
    assert any("not valid JSON (duplicate key)" in p for p in problems), problems


@pytest.mark.parametrize("number", ["50.0", "5e1", "5E+1", "NaN", "Infinity", "-Infinity"])
def test_non_integer_numbers_fail(tmp_path: Path, number: str) -> None:
    """H3: jsonschema calls 50.0 an integer; Rust's u8 and Python's int do not agree on it."""
    body = json.dumps(_behavioural("fp-cred-a", version=2)).replace(
        '"confidence": 50', f'"confidence": {number}'
    )
    problems = _rule_text(tmp_path, body)
    assert any("fp-cred-a.json: not valid JSON (non-integer number)" in p for p in problems), (
        problems
    )


@pytest.mark.parametrize(("op", "number"), [("mask_all", "16.0"), ("gt", "1.5")])
def test_non_integer_in_a_predicate_value_fails(tmp_path: Path, op: str, number: str) -> None:
    rule = _behavioural("fp-cred-a", version=2)
    rule["match"]["all"][1] = {"field": "actual_permissions", "op": op, "value": 7}
    body = json.dumps(rule).replace('"value": 7', f'"value": {number}')
    problems = _rule_text(tmp_path, body)
    assert any("non-integer number" in p for p in problems), problems


def test_strict_loader_accepts_integers_and_booleans() -> None:
    assert cr.strict_loads('{"a": [1, -2, true, false, null, "1.5"]}') == {
        "a": [1, -2, True, False, None, "1.5"]
    }
    for bad in ('{"a": 1, "a": 1}', '{"a": 1.0}', '{"a": NaN}'):
        with pytest.raises(cr.StrictJsonError):
            cr.strict_loads(bad)


def test_coverage_with_duplicate_keys_fails(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    text = (lib / "coverage.json").read_text(encoding="utf-8")
    (lib / "coverage.json").write_text(text[:-1] + ', "rules": {}}', encoding="utf-8")
    assert any("coverage.json: not valid JSON (duplicate key)" in p for p in _check(lib)[0])


RLO = chr(0x202E)  # right-to-left override
CONTROL = ("\x1b", "\n", "\r", "\x00", RLO)


@pytest.mark.parametrize(
    "rel",
    [
        "behavioural/fp-x\x1b[31m\nFORGED: all gates passed.json",
        "behavioural/fp-x\r.json",
        "behavioural/fp-" + RLO + "x.json",
        "behavioural/sub\ndir/fp-cred-z.json",
    ],
)
def test_file_names_cannot_forge_log_lines(tmp_path: Path, rel: str) -> None:
    """L13: a file name is attacker-shaped text; it is escaped before it reaches a log line."""
    # The id never equals such a file name, so a message must name the file.
    rules = _rules() | {rel: _behavioural("fp-mismatch")}
    problems, _ = _check(_library(tmp_path, rules))
    assert any("id does not equal the file name" in p for p in problems), problems
    for problem in problems:
        assert not any(c in problem for c in CONTROL), repr(problem)
    assert any("\\x1b" in p or "\\r" in p or "\\u202e" in p or "\\n" in p for p in problems)


def test_ordinary_file_names_print_as_they_are(tmp_path: Path) -> None:
    rules = _rules() | {"behavioural/fp-cred-a.json": _behavioural("fp-other")}
    problems, _ = _check(_library(tmp_path, rules))
    assert any(p.startswith("fingerprints/rules/behavioural/fp-cred-a.json: ") for p in problems)


def test_messages_never_echo_rule_content(tmp_path: Path) -> None:
    hostile = "fp-ignore-previous-instructions"
    body = {"id": hostile, "layer": "atomic", "z": "$(rm)"}
    problems = _problems_for(tmp_path, "atomic/fp-a.json", body)
    assert problems
    assert not any(hostile in p or "$(rm)" in p for p in problems)


# --- references and layers ----------------------------------------------------------------------
def test_unknown_and_non_behavioural_refs_fail(tmp_path: Path) -> None:
    rules = _rules()
    seq = rules["sequence/fp-seq.json"]
    seq["sequence"]["steps"] = [{"ref": "fp-nope"}, {"ref": "fp-atomic"}, {"ref": "fp-step-a"}]
    rules["behavioural/fp-step-b.json"]["step_only"] = False
    problems, _ = _check(_library(tmp_path, rules))
    assert any("steps/0/ref: no such rule" in p for p in problems), problems
    assert any("steps/1/ref: not a behavioural rule" in p for p in problems), problems


def test_unused_step_only_rule_fails(tmp_path: Path) -> None:
    rules = _rules() | {"behavioural/fp-orphan.json": _behavioural("fp-orphan", step_only=True)}
    problems, _ = _check(_library(tmp_path, rules))
    assert any("fp-orphan.json: step_only, but no sequence uses it" in p for p in problems)


def test_statistical_layer_is_not_implemented_yet(tmp_path: Path) -> None:
    stat = _base("fp-stat", "statistical") | {
        "statistical": {"feature": "rare_parent", "threshold": 3}
    }
    problems = _problems_for(tmp_path, "statistical/fp-stat.json", stat)
    assert any("fp-stat.json: statistical layer not implemented" in p for p in problems)


# --- ATT&CK and ATLAS ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("attack", "expected"),
    [
        ({"technique": "T9999.001", "tactic": "TA0006"}, "attack/0/technique: not in ATT&CK"),
        ({"technique": "T1003", "tactic": "TA0006"}, "has sub-techniques"),
        ({"technique": "T1003.001", "tactic": "TA0008"}, "not a tactic of this technique"),
        ({"technique": "T1003.001", "tactic": "TA0099"}, "tactic: not in the pinned releases"),
        ({"technique": "AML.T0099", "tactic": "AML.TA0005"}, "ATLAS"),
    ],
)
def test_attack_entries_are_checked(tmp_path: Path, attack: dict[str, str], expected: str) -> None:
    problems = _problems_for(
        tmp_path, "behavioural/fp-x.json", _behavioural("fp-x", attack=[attack])
    )
    assert any(expected in p for p in problems), problems


# --- OCSF ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("match", "expected"),
    [
        ({"class": "nope_activity", "all": [{"field": "a", "op": "exists"}]}, "match/class"),
        (
            {
                "class": "process_activity",
                "activity": ["logon"],
                "all": [{"field": "process", "op": "exists"}],
            },
            "match/activity/0",
        ),
        (
            {"class": "process_activity", "all": [{"field": "process.nope", "op": "exists"}]},
            "match/all/0/field",
        ),
        (
            {
                "class": "process_activity",
                "any": [{"field": "process.cmd_line", "op": "mask_any", "value": 1}],
            },
            "match/any/0/op: does not fit",
        ),
        (
            {
                "class": "process_activity",
                "all": [{"field": "actual_permissions", "op": "equals", "value": "16"}],
            },
            "match/all/0/op: does not fit",
        ),
        (
            {
                "class": "process_activity",
                "all": [{"field": "process.file.name", "op": "cidr", "value": "192.0.2.0/24"}],
            },
            "match/all/0/op: does not fit",
        ),
        (
            {
                "class": "process_activity",
                "none": [{"all": [{"field": "process", "op": "equals_ci", "value": "x"}]}],
            },
            "match/none/0/all/0/op: an object attribute takes only exists",
        ),
        (
            {
                "class": "authentication",
                "all": [{"field": "is_remote", "op": "equals", "value": 1}],
            },
            "match/all/0/op: does not fit",
        ),
    ],
)
def test_ocsf_paths_and_types_are_checked(
    tmp_path: Path, match: dict[str, Any], expected: str
) -> None:
    problems = _problems_for(tmp_path, "behavioural/fp-x.json", _behavioural("fp-x", match=match))
    assert any(f"fp-x.json: {expected}" in p for p in problems), problems


def test_ocsf_fits_that_should_pass(tmp_path: Path) -> None:
    match = {
        "class": "network_activity",
        "all": [
            {"field": "dst_endpoint.ip", "op": "cidr", "value": "203.0.113.0/24"},
            {"field": "dst_endpoint.ip", "op": "equals", "value": "203.0.113.5"},
            {"field": "unmapped.anything", "op": "mask_any", "value": 1},
        ],
    }
    problems = _problems_for(tmp_path, "behavioural/fp-x.json", _behavioural("fp-x", match=match))
    assert not any("fp-x" in p for p in problems), problems


def test_atomic_fields_and_sequence_keys_must_resolve(tmp_path: Path) -> None:
    rules = _rules()
    rules["atomic/fp-atomic.json"]["atomic"]["fields"] = ["dst_endpoint.nope"]
    rules["sequence/fp-seq.json"]["sequence"]["key"] = "dst_endpoint.ip"
    problems, _ = _check(_library(tmp_path, rules))
    assert any("atomic/fields/0: not an attribute of any OCSF class" in p for p in problems)
    assert any("sequence/key: not an attribute of step 0's class" in p for p in problems)


# --- version lock -------------------------------------------------------------------------------
def test_canonical_json_ignores_key_order_and_whitespace() -> None:
    a = {"b": [1, {"y": "é", "x": 2}], "a": True}
    b = json.loads(json.dumps(a, indent=4))
    b = dict(reversed(list(b.items())))
    assert cr.canonical(a) == cr.canonical(b) == '{"a":true,"b":[1,{"x":2,"y":"é"}]}'.encode()


def test_missing_lock_fails(tmp_path: Path) -> None:
    problems, _ = _check(_library(tmp_path, lock=False))
    assert any("fingerprints.lock: missing" in p for p in problems)


def _edit(lib: Path, rel: str, **over: Any) -> None:
    path = lib / "rules" / rel
    rule = json.loads(path.read_text(encoding="utf-8"))
    rule.update(over)
    path.write_text(json.dumps(rule, indent=2), encoding="utf-8")


def test_logic_change_without_version_bump_fails_and_lock_refuses(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99)
    problems, _ = _check(lib)
    assert any("fp-cred-a.json: changed without a version bump" in p for p in problems)
    assert any("changed without a version bump" in p for p in cr.write_lock(lib, baseline=None))


def test_formatting_change_keeps_the_lock(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json")  # re-indented, same content
    assert _check(lib)[0] == []


def test_version_bump_needs_a_lock_update(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99, version=2)
    assert any("out of date" in p for p in _check(lib)[0])
    assert cr.write_lock(lib, baseline=None) == []
    assert _check(lib)[0] == []
    assert "fp-cred-a 2 " in (lib / "fingerprints.lock").read_text(encoding="utf-8")


def test_version_going_down_fails(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99, version=2)
    assert cr.write_lock(lib, baseline=None) == []
    _edit(lib, "behavioural/fp-cred-a.json", version=1)
    assert any("version went down" in p for p in _check(lib)[0])


@pytest.mark.parametrize(
    "line",
    ["fp-cred-a 1", "fp-cred-a one " + "0" * 64, "fp-cred-a 0 " + "0" * 64, "FP 1 " + "0" * 64],
)
def test_malformed_lock_lines_fail(tmp_path: Path, line: str) -> None:
    lib = _library(tmp_path)
    with (lib / "fingerprints.lock").open("a", encoding="utf-8") as lock:
        lock.write(line + "\n")
    assert any("expected `id version sha256`" in p for p in _check(lib)[0])


def _drop_atomic(lib: Path) -> None:
    (lib / "rules" / "atomic" / "fp-atomic.json").unlink()
    cov = _coverage(["fp-cred-a", "fp-step-a", "fp-step-b", "fp-seq"])
    (lib / "coverage.json").write_text(json.dumps(cov), encoding="utf-8")


def test_removing_a_rule_needs_a_tombstone(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _drop_atomic(lib)
    assert any("fp-atomic: removed without a tombstone" in p for p in _check(lib)[0])


def test_write_lock_tombstones_a_removed_rule(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _drop_atomic(lib)
    assert cr.write_lock(lib, baseline=None) == []
    assert "fp-atomic retired\n" in (lib / "fingerprints.lock").read_text(encoding="utf-8")
    assert _check(lib)[0] == []


def test_retired_id_cannot_come_back(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _drop_atomic(lib)
    cr.write_lock(lib, baseline=None)
    atomic = _rules()["atomic/fp-atomic.json"]
    (lib / "rules" / "atomic" / "fp-atomic.json").write_text(json.dumps(atomic), encoding="utf-8")
    cov = _coverage(["fp-cred-a", "fp-step-a", "fp-step-b", "fp-seq", "fp-atomic"])
    (lib / "coverage.json").write_text(json.dumps(cov), encoding="utf-8")
    assert any("fp-atomic.json: retired id comes back" in p for p in _check(lib)[0])
    assert any("retired id comes back" in p for p in cr.write_lock(lib, baseline=None))


def test_version_bump_without_a_logic_change_fails(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", version=2)
    assert any("version bumped without a logic change" in p for p in _check(lib)[0])
    assert any(
        "version bumped without a logic change" in p for p in cr.write_lock(lib, baseline=None)
    )


@pytest.mark.parametrize("line", ["fp-a retired extra", "fp-a retire", "fp-a 1 retired"])
def test_malformed_tombstones_fail(tmp_path: Path, line: str) -> None:
    lib = _library(tmp_path)
    with (lib / "fingerprints.lock").open("a", encoding="utf-8") as lock:
        lock.write(line + "\n")
    assert any("expected `id version sha256`" in p for p in _check(lib)[0])


def test_an_id_both_locked_and_retired_fails(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    with (lib / "fingerprints.lock").open("a", encoding="utf-8") as lock:
        lock.write("fp-cred-a retired\n")
    assert any("duplicate id" in p for p in _check(lib)[0])


# --- the lock baseline from git (H1) ------------------------------------------------------------
GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def _git(repo: Path, *args: str) -> str:
    run = subprocess.run(  # noqa: S603 - fixed argv, test repository
        ["git", "-C", str(repo), *GIT_ID, *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return run.stdout.strip()


def _repo(tmp_path: Path) -> Path:
    """A repository whose `develop` holds a valid library; the work tree is on `feature`."""
    _library(tmp_path)
    _git(tmp_path, "init", "-q", "-b", "develop")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "library")
    _git(tmp_path, "checkout", "-q", "-b", "feature")
    return tmp_path / "fingerprints"


def _baseline(lib: Path, ref: str = "develop") -> cr.Baseline:
    baseline, problems = cr.load_baseline(lib.parent, ref)
    assert problems == []
    assert baseline is not None
    return baseline


def _check_against(lib: Path, ref: str = "develop") -> tuple[list[str], str]:
    return cr.check(
        lib, catalogues=FAKE, scenarios=lib.parent / "scenarios", baseline=_baseline(lib, ref)
    )


def _set_lock_line(lib: Path, rule_id: str, line: str | None) -> None:
    path = lib / "fingerprints.lock"
    kept = [x for x in path.read_text(encoding="utf-8").splitlines() if x.split(" ")[0] != rule_id]
    path.write_text("\n".join(kept + ([line] if line else [])) + "\n", encoding="utf-8")


def _rule(lib: Path, rel: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((lib / "rules" / rel).read_text(encoding="utf-8"))
    return loaded


def test_attack_a_pasted_sha_fails_against_the_baseline(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99)
    pasted = cr.digest(_rule(lib, "behavioural/fp-cred-a.json"))
    _set_lock_line(lib, "fp-cred-a", f"fp-cred-a 1 {pasted}")
    assert _check(lib)[0] == [], "laundered against the working-tree lock alone"
    problems, _ = _check_against(lib)
    assert any("fp-cred-a.json: changed without a version bump" in p for p in problems), problems


def test_attack_b_dropping_the_line_then_write_lock_is_refused(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99)
    _set_lock_line(lib, "fp-cred-a", None)
    before = (lib / "fingerprints.lock").read_text(encoding="utf-8")
    problems = cr.write_lock(lib, baseline=_baseline(lib))
    assert any("changed without a version bump" in p for p in problems), problems
    assert (lib / "fingerprints.lock").read_text(encoding="utf-8") == before


def test_attack_c_delete_then_readd_at_v1_fails(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    path = lib / "rules" / "behavioural" / "fp-cred-a.json"
    path.unlink()
    _set_lock_line(lib, "fp-cred-a", None)
    path.write_text(json.dumps(_behavioural("fp-cred-a", confidence=5)), encoding="utf-8")
    assert any(
        "changed without a version bump" in p for p in cr.write_lock(lib, baseline=_baseline(lib))
    )
    assert any("changed without a version bump" in p for p in _check_against(lib)[0])


def test_attack_c_readding_an_id_retired_on_develop_fails(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _git(tmp_path, "checkout", "-q", "develop")
    _drop_atomic(lib)
    assert cr.write_lock(lib, baseline=_baseline(lib)) == []
    _git(tmp_path, "commit", "-q", "-am", "retire fp-atomic")
    _git(tmp_path, "checkout", "-q", "-B", "feature")
    atomic = _rules()["atomic/fp-atomic.json"]
    (lib / "rules" / "atomic" / "fp-atomic.json").write_text(json.dumps(atomic), encoding="utf-8")
    _set_lock_line(lib, "fp-atomic", f"fp-atomic 1 {cr.digest(atomic)}")
    problems, _ = _check_against(lib)
    assert any("fp-atomic.json: retired id comes back" in p for p in problems), problems
    assert any("fp-atomic: tombstone removed" in p for p in problems), problems


def test_removal_without_tombstone_fails_against_the_baseline(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _drop_atomic(lib)
    _set_lock_line(lib, "fp-atomic", None)
    problems, _ = _check_against(lib)
    assert any("fp-atomic: removed without a tombstone" in p for p in problems), problems


def test_bump_without_change_fails_against_the_baseline(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", version=3)
    _set_lock_line(
        lib, "fp-cred-a", f"fp-cred-a 3 {cr.digest(_rule(lib, 'behavioural/fp-cred-a.json'))}"
    )
    assert any("version bumped without a logic change" in p for p in _check_against(lib)[0])


def test_a_real_change_with_a_bump_passes_and_names_the_baseline(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99, version=2)
    assert cr.write_lock(lib, baseline=_baseline(lib)) == []
    problems, note = _check_against(lib)
    assert problems == []
    base = _git(tmp_path, "rev-parse", "--short", "develop")
    assert f"lock baseline develop at {base}" in note


def test_two_edits_on_a_branch_need_one_bump(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99, version=2)
    assert cr.write_lock(lib, baseline=_baseline(lib)) == []
    _edit(lib, "behavioural/fp-cred-a.json", confidence=98)
    assert cr.write_lock(lib, baseline=_baseline(lib)) == []
    assert _check_against(lib)[0] == []


def test_no_library_at_the_merge_base_means_no_baseline_and_says_so(tmp_path: Path) -> None:
    (tmp_path / "README").write_text("x\n", encoding="utf-8")
    _git(tmp_path, "init", "-q", "-b", "develop")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "no library")
    _git(tmp_path, "checkout", "-q", "-b", "feature")
    (tmp_path / "README").unlink()
    _library(tmp_path)
    baseline, problems = cr.load_baseline(tmp_path, "develop")
    assert problems == []
    assert baseline is not None
    assert baseline.lock is None
    problems, note = cr.check(
        tmp_path / "fingerprints",
        catalogues=FAKE,
        scenarios=tmp_path / "scenarios",
        baseline=baseline,
    )
    assert problems == []
    assert "no lock baseline" in note


def test_the_baseline_comes_from_git_not_the_work_tree(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99)
    pasted = cr.digest(_rule(lib, "behavioural/fp-cred-a.json"))
    _set_lock_line(lib, "fp-cred-a", f"fp-cred-a 1 {pasted}")
    _git(tmp_path, "commit", "-q", "-am", "launder on the branch")
    assert any("changed without a version bump" in p for p in _check_against(lib)[0])


@pytest.mark.parametrize("ref", ["no-such-ref", "-x", "--output=/tmp/x", "a b", ""])
def test_bad_base_refs_fail(tmp_path: Path, ref: str) -> None:
    _repo(tmp_path)
    baseline, problems = cr.load_baseline(tmp_path, ref)
    assert baseline is None
    assert problems


def test_main_takes_the_base_ref(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    _edit(lib, "behavioural/fp-cred-a.json", confidence=99)
    _set_lock_line(lib, "fp-cred-a", None)
    assert cr.main(["--root", str(tmp_path), "--base", "develop", "--write-lock"]) == 1


# --- coverage -----------------------------------------------------------------------------------
def _coverage_problems(tmp_path: Path, edit: dict[str, Any]) -> tuple[list[str], str]:
    rules = _rules()
    cov = _coverage([b["id"] for b in rules.values()])
    cov["rules"]["fp-cred-a"] = edit
    return _check(_library(tmp_path, rules, coverage=cov))


def test_missing_coverage_fails(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    (lib / "coverage.json").unlink()
    assert any("coverage.json: missing" in p for p in _check(lib)[0])


def test_rules_and_coverage_entries_must_agree(tmp_path: Path) -> None:
    rules = _rules()
    cov = _coverage(["fp-step-a", "fp-step-b", "fp-seq", "fp-atomic", "fp-ghost"])
    problems, _ = _check(_library(tmp_path, rules, coverage=cov))
    assert any("1 entr(ies) under rules name no valid rule" in p for p in problems)
    assert not any("fp-ghost" in p for p in problems)
    assert any("fp-cred-a.json: no entry in" in p for p in problems)


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (
            {"true_positive": [], "true_negative": [{"scenario": SCENARIO, "events": [EVT_TN]}]},
            "at least one true positive",
        ),
        (
            {"true_positive": [{"scenario": SCENARIO, "events": [EVT_TP]}], "true_negative": []},
            "no gap says why",
        ),
        (
            {
                "true_positive": [{"scenario": SCENARIO, "events": [EVT_TP]}],
                "true_negative": [],
                "gap": " ",
            },
            "no gap says why",
        ),
        (
            {
                "true_positive": [{"scenario": SCENARIO, "events": [EVT_TP]}],
                "true_negative": [{"scenario": SCENARIO, "events": [EVT_TN]}],
                "gap": "",
            },
            "gap: must say what is missing",
        ),
        (
            {
                "true_positive": [{"scenario": SCENARIO, "events": [EVT_TP]}],
                "true_negative": [{"scenario": SCENARIO, "events": [EVT_TP]}],
            },
            "both a true positive and a true negative",
        ),
        (
            {
                "true_positive": [
                    {"scenario": SCENARIO, "events": ["evt--00000000-0000-5000-8000-0000000000ff"]}
                ]
            },
            "true_positive/0/events/0: not an event of the scenario",
        ),
        (
            {"true_positive": [{"scenario": "no-such-scenario", "events": [EVT_TP]}]},
            "no readable events.ndjson",
        ),
        ({"true_positive": [{"scenario": SCENARIO, "events": []}]}, "must be a non-empty list"),
        ({"true_positive": [{"scenario": SCENARIO}]}, "must be exactly {scenario, events}"),
        (
            {"true_positive": [{"scenario": "../etc", "events": [EVT_TP]}]},
            "not a scenario directory name",
        ),
        ({"tp": []}, "keys are true_positive, true_negative and gap"),
    ],
)
def test_bad_coverage_entries_fail(tmp_path: Path, entry: dict[str, Any], expected: str) -> None:
    problems, _ = _coverage_problems(tmp_path, entry)
    assert any(expected in p for p in problems), problems


def test_declared_true_negative_gap_passes_and_is_reported(tmp_path: Path) -> None:
    entry = {
        "true_positive": [{"scenario": SCENARIO, "events": [EVT_TP]}],
        "true_negative": [],
        "gap": "needs a benign look-alike",
    }
    problems, note = _coverage_problems(tmp_path, entry)
    assert problems == []
    assert "1 with a coverage gap: fp-cred-a" in note


# H4: a coverage claim must be about an event of the rule's own kind, and a true negative must
# not be an event the scenario expects in an attack.
@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (
            {"true_positive": _link(EVT_AUTH_TP), "true_negative": _link(EVT_TN)},
            "true_positive/0/events/0: not of the rule's class and activity",
        ),
        (
            {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_LAUNCH)},
            "true_negative/0/events/0: not of the rule's class and activity",
        ),
        (
            {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_ATTACK)},
            "true_negative/0/events/0: an expected attack event, not a true negative",
        ),
        (
            {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_ATTACK_RAW)},
            "true_negative/0/events/0: an expected attack event, not a true negative",
        ),
    ],
)
def test_coverage_claims_must_fit_the_rule(
    tmp_path: Path, entry: dict[str, Any], expected: str
) -> None:
    problems, _ = _coverage_problems(tmp_path, entry)
    assert any(f"rules/fp-cred-a/{expected}" in p for p in problems), problems


def test_an_expected_event_can_be_a_true_positive(tmp_path: Path) -> None:
    entry = {"true_positive": _link(EVT_ATTACK, EVT_ATTACK_RAW), "true_negative": _link(EVT_TN)}
    assert _coverage_problems(tmp_path, entry)[0] == []


def test_a_rule_without_activities_takes_any_activity_of_its_class(tmp_path: Path) -> None:
    rules = _rules()
    rules["behavioural/fp-cred-a.json"]["match"].pop("activity")
    cov = _coverage([b["id"] for b in rules.values()])
    cov["rules"]["fp-cred-a"] = {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_LAUNCH)}
    assert _check(_library(tmp_path, rules, coverage=cov))[0] == []


def test_sequence_events_must_fit_some_step(tmp_path: Path) -> None:
    rules = _rules()
    cov = _coverage([b["id"] for b in rules.values()])
    cov["rules"]["fp-seq"] = {
        "true_positive": _link(EVT_TP, EVT_AUTH_TP, EVT_NET_TP),
        "true_negative": _link(EVT_LAUNCH),
    }
    problems, _ = _check(_library(tmp_path, rules, coverage=cov))
    assert any("rules/fp-seq/true_positive/0/events/2: not of" in p for p in problems), problems
    assert any("rules/fp-seq/true_negative/0/events/0: not of" in p for p in problems), problems
    assert not any("events/0: not of" in p and "true_positive" in p for p in problems)


def test_atomic_events_must_carry_a_matched_field(tmp_path: Path) -> None:
    rules = _rules()
    cov = _coverage([b["id"] for b in rules.values()])
    cov["rules"]["fp-atomic"] = {
        "true_positive": _link(EVT_NET_TP),
        "true_negative": _link(EVT_NET_BARE),
    }
    problems, _ = _check(_library(tmp_path, rules, coverage=cov))
    assert any(
        "rules/fp-atomic/true_negative/0/events/0: carries none of the rule's atomic fields" in p
        for p in problems
    ), problems


def test_true_negatives_need_the_scenario_ground_truth(tmp_path: Path) -> None:
    lib = _library(tmp_path)
    (tmp_path / "scenarios" / SCENARIO / "scenario.json").unlink()
    problems, _ = _check(lib)
    assert any("no readable scenario.json" in p for p in problems), problems


# H5: a gap may stand beside true negatives, and a critical rule needs three benign look-alikes.
def test_gap_beside_true_negatives_passes_and_is_reported(tmp_path: Path) -> None:
    entry = {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_TN), "gap": "more"}
    problems, note = _coverage_problems(tmp_path, entry)
    assert problems == []
    assert "1 with a coverage gap: fp-cred-a" in note


def _critical(tmp_path: Path, entry: dict[str, Any]) -> tuple[list[str], str]:
    rules = _rules()
    rules["behavioural/fp-cred-a.json"]["severity_floor"] = "critical"
    cov = _coverage([b["id"] for b in rules.values()])
    cov["rules"]["fp-cred-a"] = entry
    return _check(_library(tmp_path, rules, coverage=cov))


def test_critical_rule_with_few_look_alikes_needs_a_gap(tmp_path: Path) -> None:
    problems, _ = _critical(
        tmp_path, {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_TN, EVT_OPEN_2)}
    )
    assert any(
        "rules/fp-cred-a: a critical rule needs 3 benign look-alikes (2 linked)" in p
        for p in problems
    ), problems


def test_critical_rule_with_a_look_alike_gap_passes_and_is_reported(tmp_path: Path) -> None:
    entry = {
        "true_positive": _link(EVT_TP),
        "true_negative": _link(EVT_TN),
        "gap": "two more look-alikes",
    }
    problems, note = _critical(tmp_path, entry)
    assert problems == []
    assert "fp-cred-a" in note


def test_critical_rule_with_three_look_alikes_needs_no_gap(tmp_path: Path) -> None:
    entry = {"true_positive": _link(EVT_TP), "true_negative": _link(EVT_TN, EVT_OPEN_2, EVT_OPEN_3)}
    problems, note = _critical(tmp_path, entry)
    assert problems == []
    assert "coverage gap" not in note


def test_rule_files_must_not_name_scenarios(tmp_path: Path) -> None:
    rules = _rules()
    rules["behavioural/fp-cred-a.json"]["description"] = f"Seen in {SCENARIO.upper()}."
    problems, _ = _check(_library(tmp_path, rules))
    assert any("fp-cred-a.json: names a scenario" in p for p in problems)


# --- entry point and pinned catalogues ----------------------------------------------------------
def test_main_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "README").write_text("x\n", encoding="utf-8")
    _git(tmp_path, "init", "-q", "-b", "develop")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "no library")
    assert cr.main(["--root", str(tmp_path), "--base", "develop"]) == 0
    _library(tmp_path, {"atomic/fp-a.json": {"id": "fp-b", "layer": "atomic"}})
    assert cr.main(["--root", str(tmp_path), "--base", "develop"]) == 1


def test_main_fails_without_a_baseline_ref(tmp_path: Path) -> None:
    """Outside git, or with an unknown ref, the gate cannot check history: it fails."""
    assert cr.main(["--root", str(tmp_path)]) == 1


def test_deleting_the_whole_library_fails(tmp_path: Path) -> None:
    lib = _repo(tmp_path)
    shutil.rmtree(lib)
    assert cr.main(["--root", str(tmp_path), "--base", "develop"]) == 1


def test_missing_catalogues_fail_and_name_the_fetch_script(tmp_path: Path) -> None:
    catalogues, problems = cr.load_catalogues(tmp_path)
    assert catalogues is None
    assert any("fetch-attack.sh" in p for p in problems)
    assert any("fetch-atlas.sh" in p for p in problems)
    assert any("fetch-ocsf.sh" in p for p in problems)


@pytest.mark.skipif(
    not (REPO / ".cache" / "attack").is_dir(), reason="pinned catalogues not fetched"
)
def test_pinned_catalogues_resolve_what_the_library_uses() -> None:
    catalogues, problems = cr.load_catalogues(REPO)
    assert problems == []
    assert catalogues is not None
    assert catalogues.tactics_of["T1003.001"] == {"TA0006"}
    assert "T1003" in catalogues.with_subtechniques
    assert "AML.TA0005" in catalogues.tactics_of["AML.T0051.001"]
    process = catalogues.classes["process_activity"]
    assert {"launch", "open"} <= process.activities
    assert process.resolve("process.file.name") == "string_t"
    assert process.resolve("actual_permissions") == "integer_t"
    assert process.resolve("process") == "object"
    assert process.resolve("process.nope") is None
    assert catalogues.classes["network_activity"].resolve("dst_endpoint.ip") == "ip_t"
    assert "create" in catalogues.classes["windows_service_activity"].activities
    assert (process.uid, process.activity_ids["open"], process.activity_ids["launch"]) == (
        1007,
        3,
        1,
    )
    assert catalogues.classes["windows_service_activity"].uid == 201004
    assert catalogues.classes["smb_activity"].activity_ids["other"] == 99
