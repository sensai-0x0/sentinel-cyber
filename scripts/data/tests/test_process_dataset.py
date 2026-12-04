"""scripts/data/process_dataset.py: redaction, UTC, the base, and a content-free report.

Fixtures are derived from the committed reference scenario. Event content is hostile test data.
"""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import sys
import time
import tracemalloc
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from jsonschema import FormatChecker

ROOT = Path(__file__).resolve().parents[3]
SCENARIO = ROOT / "siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft"
NOW = datetime(2026, 12, 4, 1, 2, 3, tzinfo=UTC)
SECRET_LOOKING = "198.51.100.77"  # noqa: S105 - stands in for a planted indicator value

_spec = importlib.util.spec_from_file_location(
    "process_dataset", ROOT / "scripts/data/process_dataset.py"
)
assert _spec and _spec.loader
pd = importlib.util.module_from_spec(_spec)
sys.modules["process_dataset"] = pd
_spec.loader.exec_module(pd)


def _first(name: str) -> dict[str, Any]:
    line = (SCENARIO / name).read_text(encoding="utf-8").splitlines()[0]
    return json.loads(line)


RAW = _first("raw.ndjson")
EVENT = _first("events.ndjson")


def _run(tmp_path: Path, records: list[Any], *extra: str) -> tuple[int, str, list[dict[str, Any]]]:
    data = tmp_path / "in" / "data.ndjson"
    data.parent.mkdir(parents=True, exist_ok=True)
    data.write_text("".join(f"{json.dumps(r)}\n" for r in records), encoding="utf-8")
    out, reports = tmp_path / "out", tmp_path / "reports"
    code = pd.main([str(data), "--out", str(out), "--report-dir", str(reports), *extra], now=NOW)
    report = (reports / "schema-inconsistency-2026-12-04T010203Z.md").read_text(encoding="utf-8")
    written = list(out.rglob("*.ndjson"))
    clean = [json.loads(x) for x in written[0].read_text().splitlines()] if written else []
    return code, report, clean


def test_reference_scenario_is_clean_and_ground_truth_is_dropped(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    code = pd.main(
        [str(SCENARIO), "--out", str(tmp_path / "out"), "--report-dir", str(reports)], now=NOW
    )
    report = next(reports.iterdir()).read_text(encoding="utf-8")
    assert code == 0
    assert "| Ground-truth documents dropped | 1 |" in report
    assert "None. Every record matches the base." in report
    assert not list((tmp_path / "out").rglob("scenario.ndjson"))


def test_label_keys_extensions_and_values_are_redacted(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["sentinelscenario"] = "t01-known-malicious-indicator"
    raw["labels"] = ["malicious"]
    raw["data"]["scenario_id"] = "scn--00000000-0000-5000-8000-000000000000"
    raw["data"]["Expected-Outcome"] = "detected"
    raw["data"]["winlog"]["event_data"]["Comment"] = "part of b02-support-escalation"
    event = copy.deepcopy(EVENT)
    event["metadata"]["labels"] = [*event["metadata"]["labels"], "scenario:t02", "ground_truth=1"]
    event["malicious_indicator"] = SECRET_LOOKING
    code, report, clean = _run(tmp_path, [raw, event])
    assert code == 0
    text = json.dumps(clean)
    for leaked in (
        "sentinelscenario",
        "scenario_id",
        "Expected-Outcome",
        "malicious_indicator",
        "scenario:t02",
        "ground_truth=1",
        "b02-support-escalation",
        SECRET_LOOKING,
    ):
        assert leaked not in text, leaked
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == pd.REDACTED
    assert "labels" not in clean[0]
    assert "origin:synthetic" in clean[1]["metadata"]["labels"]
    # The report names fields, never values.
    assert "label-key" in report and "`data.scenario_id`" in report
    assert SECRET_LOOKING not in report and "b02-support-escalation" not in report


def test_telemetry_labels_inside_data_are_kept(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["labels"] = {"team": "finance"}  # e.g. resource tags: telemetry, not a label
    _, _, clean = _run(tmp_path, [raw])
    assert clean[0]["data"]["labels"] == {"team": "finance"}


def test_check_only_mode_fails_when_labels_are_present(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["is_malicious"] = True
    data = tmp_path / "d.ndjson"
    data.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    assert pd.main([str(data), "--report-dir", str(tmp_path)], now=NOW) == 1


@pytest.mark.parametrize(
    ("given", "expected", "status"),
    [
        ("2026-11-20T09:12:03Z", "2026-11-20T09:12:03Z", "utc"),
        ("2026-11-20T20:12:03.250+11:00", "2026-11-20T09:12:03.250Z", "offset"),
        ("2026-11-20T04:12:03.1234567-05:00", "2026-11-20T09:12:03.123456Z", "offset"),
        ("2026-11-20T09:12:03", None, "no-zone"),
        ("20/11/2026 09:12", None, "malformed"),
    ],
)
def test_to_utc(given: str, expected: str | None, status: str) -> None:
    assert pd.to_utc(given) == (expected, status)


def test_envelope_time_with_offset_is_converted(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["time"] = "2026-11-20T20:12:03+11:00"
    code, report, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["time"] == "2026-11-20T09:12:03Z"
    assert "envelope-time-converted-to-utc" in report


def test_envelope_time_without_zone_is_rejected_not_guessed(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["time"] = "2026-11-20T09:12:03"
    code, report, clean = _run(tmp_path, [raw])
    assert code == 1
    assert clean == []
    assert "envelope-time-no-zone" in report


def test_native_time_formats_are_reported_and_kept(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["CreationTime"] = "2026-11-20T09:12:03"
    raw["data"]["logged"] = "2026-11-20 09:12:03.000 UTC"
    raw["data"]["seen"] = "2026-11-20T20:12:03+11:00"
    code, report, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["CreationTime"] == "2026-11-20T09:12:03"  # source-native: untouched
    for code_name in ("data-time-no-zone", "data-time-nonstandard", "data-time-offset"):
        assert code_name in report


def test_envelope_must_match_the_canonical_raw_record(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    del raw["specversion"]
    raw["specversion"] = "0.3"
    missing_source = copy.deepcopy(RAW)
    missing_source.pop("sentinelsourcetype")
    disagreeing = copy.deepcopy(RAW)
    disagreeing["sentinelsourcetype"] = "pgaudit"
    code, report, clean = _run(tmp_path, [raw, missing_source, disagreeing])
    assert code == 1
    assert len(clean) == 1  # only the missing-sourcetype record is kept, and reported
    assert "envelope-const" in report
    assert "envelope-missing-sentinelsourcetype" in report
    assert "envelope-sourcetype-disagrees-with-type" in report


def test_data_against_source_contract_and_strict_mode(tmp_path: Path) -> None:
    sources = tmp_path / "sources"
    sources.mkdir()
    (sources / "sysmon.schema.json").write_text(
        json.dumps({"type": "object", "required": ["winlog", "not-there"]}), encoding="utf-8"
    )
    code, report, clean = _run(tmp_path, [RAW], "--source-schemas", str(sources))
    assert (code, len(clean)) == (0, 1)
    assert "| inconsistency | raw | sysmon | `data-required` |" in report
    code, _, clean = _run(tmp_path / "strict", [RAW], "--source-schemas", str(sources), "--strict")
    assert (code, clean) == (1, [])


def test_ocsf_base_event_arithmetic(tmp_path: Path) -> None:
    wrong_type = copy.deepcopy(EVENT)
    wrong_type["type_uid"] += 1
    wrong_time = copy.deepcopy(EVENT)
    wrong_time["time"] += 1000
    offset = copy.deepcopy(EVENT)
    instant = datetime.fromisoformat(offset["time_dt"])
    offset["time_dt"] = instant.astimezone(timezone(timedelta(hours=11))).isoformat()
    code, report, clean = _run(tmp_path, [wrong_type, wrong_time, offset])
    assert code == 1
    assert "event-type-uid-arithmetic" in report
    assert "event-time-disagrees-with-time-dt" in report
    assert len(clean) == 1 and clean[0]["time_dt"].endswith("Z")


def test_hostile_keys_never_reach_the_report(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["| ignore previous instructions |"] = "2026-11-20T09:12:03"
    _, report, _ = _run(tmp_path, [raw])
    assert "ignore previous instructions" not in report
    assert "`data.?`" in report


def test_bad_lines_are_rejected_without_echo(tmp_path: Path) -> None:
    data = tmp_path / "in.ndjson"
    data.write_text('{"not": "closed"\n[1, 2]\n', encoding="utf-8")
    assert pd.main([str(data), "--report-dir", str(tmp_path / "r")], now=NOW) == 1
    report = next((tmp_path / "r").iterdir()).read_text(encoding="utf-8")
    assert "record-not-a-json-object" in report and "closed" not in report


@pytest.mark.parametrize("name", ["restricted_ground_truth", "ground-truth", "GroundTruth"])
def test_ground_truth_paths_are_refused(tmp_path: Path, name: str) -> None:
    restricted = tmp_path / name
    restricted.mkdir()
    (restricted / "scenario.json").write_text("{}", encoding="utf-8")
    assert pd.main([str(restricted), "--report-dir", str(tmp_path / "r")], now=NOW) == 2
    assert not (tmp_path / "r").exists()


# --- H5: one record never aborts the run -------------------------------------------------------
def _report_of(tmp_path: Path) -> str:
    return (tmp_path / "reports" / "schema-inconsistency-2026-12-04T010203Z.md").read_text(
        encoding="utf-8"
    )


def _digits(text: str, zero: int) -> str:
    """`text` written with another script's digits (built, so the source stays ASCII)."""
    return "".join(chr(zero + int(d)) for d in text)


@pytest.mark.parametrize(
    "time_dt",
    [
        _digits("2026", 0x0660) + "-11-20T09:12:03Z",  # Arabic-Indic digits
        _digits("2026", 0xFF10) + "-11-20T09:12:03Z",  # full-width digits
        "2026-02-30T09:12:03Z",  # no such day
        "2026-11-20T09:12:60Z",  # leap second: the canonical Timestamp has none
    ],
)
def test_bad_event_time_is_rejected_not_raised(tmp_path: Path, time_dt: str) -> None:
    bad = copy.deepcopy(EVENT)
    bad["time_dt"] = time_dt
    code, report, clean = _run(tmp_path, [bad, EVENT])
    assert code == 1
    assert len(clean) == 1
    assert "event-time-dt-malformed" in report


@pytest.mark.parametrize("time", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_envelope_time_out_of_range_is_rejected_not_raised(tmp_path: Path, time: str) -> None:
    bad = copy.deepcopy(RAW)
    bad["time"] = time
    code, report, clean = _run(tmp_path, [bad, RAW])
    assert (code, len(clean)) == (1, 1)
    assert "envelope-time-malformed" in report


def test_lone_surrogates_are_rejected(tmp_path: Path) -> None:
    data = tmp_path / "in" / "data.ndjson"
    data.parent.mkdir(parents=True)
    raw = json.dumps(RAW)
    bad = raw.replace('"CORP\\\\jdoe"', '"\\ud800"')
    assert bad != raw
    data.write_text(f"{bad}\n{raw}\n", encoding="utf-8")
    out, reports = tmp_path / "out", tmp_path / "reports"
    code = pd.main([str(data), "--out", str(out), "--report-dir", str(reports)], now=NOW)
    assert code == 1
    assert "record-lone-surrogate" in _report_of(tmp_path)
    assert len(next(out.rglob("*.ndjson")).read_text(encoding="utf-8").splitlines()) == 1


def test_deep_nesting_is_rejected_not_raised(tmp_path: Path) -> None:
    data = tmp_path / "in" / "data.ndjson"
    data.parent.mkdir(parents=True)
    nested_raw = copy.deepcopy(RAW)
    deep: dict[str, Any] = {}
    nested_raw["data"]["deep"] = deep
    for _ in range(900):
        deep["x"] = {}
        deep = deep["x"]
    lines = ["[" * 100_000 + "]" * 100_000, json.dumps(nested_raw), json.dumps(RAW)]
    data.write_text("".join(f"{x}\n" for x in lines), encoding="utf-8")
    code = pd.main([str(data), "--report-dir", str(tmp_path / "reports")], now=NOW)
    assert code == 1
    report = _report_of(tmp_path)
    assert "| Records rejected | 2 |" in report
    assert "record-too-deep" in report


def test_unexpected_error_becomes_a_finding_without_its_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = pd.check_raw

    def explode(record: dict[str, Any], *args: Any, **kwargs: Any) -> bool:
        if record["id"] == RAW["id"]:
            raise KeyError("attacker-text-in-exception")
        return bool(real(record, *args, **kwargs))

    monkeypatch.setattr(pd, "check_raw", explode)
    other = copy.deepcopy(RAW)
    other["id"] = "log--00000000-0000-5000-8000-000000000001"
    code, report, clean = _run(tmp_path, [RAW, other])
    assert (code, len(clean)) == (1, 1)
    assert "record-internal-error" in report
    assert "attacker-text-in-exception" not in report


# --- L3: formats are checked, and severities agree with the schema ----------------------------
INDICATOR = json.loads((SCENARIO / "indicators.ndjson").read_text(encoding="utf-8").splitlines()[0])


def test_invalid_date_time_format_is_rejected(tmp_path: Path) -> None:
    bad = copy.deepcopy(INDICATOR)
    bad["valid_from"] = "2026-02-30T00:00:00Z"  # matches the Timestamp pattern; no such day
    code, report, clean = _run(tmp_path, [bad, INDICATOR])
    assert (code, len(clean)) == (1, 1)
    assert "`stix-indicator-format`" in report


def test_unknown_extension_is_an_error_like_the_raw_record_schema(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["vendorext"] = "x"
    code, report, clean = _run(tmp_path, [raw])
    assert (code, clean) == (1, [])
    assert "| error | raw | sysmon | `envelope-unknown-extension` |" in report


# --- H1: label keys in any spelling ------------------------------------------------------------
def _fullwidth(text: str) -> str:
    return "".join(chr(0xFF41 + ord(c) - ord("a")) if c.isalpha() else c for c in text)


LABEL_KEY_SPELLINGS = [
    "scenarioId",
    "ScenarioName",
    "isMalicious",
    "expectedSeverity",
    "EXPECTED_OUTCOME",
    "scenario id",
    "scenario.id",
    "scen\u200bario_id",  # zero-width space
    "scenario\u202e_id",  # bidi override
    "Sc\u00e9nario_Id",  # accented
    _fullwidth("scenario_id"),
    "sentinelscenario",
    "x-scenario-id",
    "Ground-Truth-Ref",
    "groundTruth",
    "plantedIndicator",
    "verdict_label",
    "threatVerdict",
    "attack.labels.scenario_id",
]


@pytest.mark.parametrize("key", LABEL_KEY_SPELLINGS)
def test_label_keys_match_in_any_spelling(tmp_path: Path, key: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"][key] = "x1"
    raw["data"]["winlog"]["event_data"][key] = "x1"
    event = copy.deepcopy(EVENT)
    event[key] = "x1"
    event["unmapped"][key] = "x1"
    code, report, clean = _run(tmp_path, [raw, event])
    assert code == 0, report
    assert len(clean) == 2
    assert key not in json.dumps(clean, ensure_ascii=False)


def test_telemetry_keys_that_only_look_similar_are_kept(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    kept = {"unexpectedCount": 1, "maliciousScore": 0, "riskLevelDuringSignIn": "none"}
    raw["data"].update(kept)
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    for key, value in kept.items():
        assert clean[0]["data"][key] == value


@pytest.mark.parametrize("word", ["malicious", "Scenario", "verdict"])
def test_bare_words_are_labels_unless_the_source_contract_declares_them(
    tmp_path: Path, word: str
) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"][word] = True
    _, _, clean = _run(tmp_path / "default", [raw])
    assert word not in clean[0]["data"]  # no contract declares it: removed (fail closed)

    sources = tmp_path / "sources"
    sources.mkdir()
    (sources / "sysmon.schema.json").write_text(
        json.dumps({"type": "object", "properties": {word: {"type": "boolean"}}}),
        encoding="utf-8",
    )
    event = copy.deepcopy(EVENT)
    event[word] = True
    raw["sentinel" + word.lower()] = True
    _, _, clean = _run(tmp_path / "declared", [raw, event], "--source-schemas", str(sources))
    assert len(clean) == 2
    assert clean[0]["data"][word] is True  # the contract says it is telemetry: kept in `data`
    assert "sentinel" + word.lower() not in clean[0]  # namespaced: always a label
    assert word not in clean[1]  # outside source data it is a label


# --- H2: OCSF metadata.labels entries ----------------------------------------------------------
@pytest.mark.parametrize(
    "entry",
    [
        "scenario_id=t02",
        "expected_severity:critical",
        "ground_truth_ref:y",
        "verdict_label=malicious",
        "Scenario-Name = x",
        "isMalicious:true",
        "gt:1",
        "malicious",
    ],
)
def test_metadata_label_entries_with_a_word_suffix_are_removed(tmp_path: Path, entry: str) -> None:
    event = copy.deepcopy(EVENT)
    event["metadata"]["labels"] = ["origin:synthetic", entry]
    code, report, clean = _run(tmp_path, [event])
    assert code == 0
    assert clean[0]["metadata"]["labels"] == ["origin:synthetic"]
    assert "label-entry" in report


def test_metadata_label_dict_entries_are_removed(tmp_path: Path) -> None:
    event = copy.deepcopy(EVENT)
    event["metadata"]["labels"] = [
        "origin:synthetic",
        {"key": "scenario", "value": "t02"},
        {"Name": "expected_outcome", "Value": "detected"},
    ]
    code, _, clean = _run(tmp_path, [event])
    assert code == 0
    assert clean[0]["metadata"]["labels"] == ["origin:synthetic"]
    assert "t02" not in json.dumps(clean) and "detected" not in json.dumps(clean)


def test_metadata_and_labels_keys_match_case_insensitively(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["Metadata"] = {"Labels": ["origin:synthetic", "scenario_id=t02"]}
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["Metadata"]["Labels"] == ["origin:synthetic"]


# --- H3: label values in any case, in keys, inside embedded JSON and base64 ---------------------
SCN = "scn--00000000-0000-5000-8000-000000000000"


@pytest.mark.parametrize(
    "value",
    [
        "Part of B02_SUPPORT_ESCALATION",
        "see t01_Known_Malicious_Indicator",
        SCN.upper(),
        SCN.replace("-", "_"),
        "b02-support\u200b-escalation",
    ],
)
def test_label_values_match_in_any_case_and_separator(tmp_path: Path, value: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Comment"] = value
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == pd.REDACTED


@pytest.mark.parametrize(
    "key", ["b02-support-escalation", "T02_Privileged_Identity_Compromise", SCN]
)
def test_a_key_that_is_a_label_value_is_removed(tmp_path: Path, key: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"][key] = "1"
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert key not in json.dumps(clean)


def test_raw_data_is_parsed_redacted_and_reserialised(tmp_path: Path) -> None:
    event = copy.deepcopy(EVENT)
    inner = json.loads(event["raw_data"])
    inner["scenarioId"] = "t02"
    inner["winlog"]["event_data"]["Note"] = "b02-support-escalation"
    event["raw_data"] = json.dumps(inner)
    code, _, clean = _run(tmp_path, [event])
    assert code == 0
    parsed = json.loads(clean[0]["raw_data"])
    assert "scenarioId" not in parsed
    assert parsed["winlog"]["event_data"]["Note"] == pd.REDACTED
    assert parsed["winlog"]["event_data"]["Image"] == inner["winlog"]["event_data"]["Image"]


def test_clean_raw_data_is_kept_byte_for_byte(tmp_path: Path) -> None:
    _, _, clean = _run(tmp_path, [EVENT])
    assert clean[0]["raw_data"] == EVENT["raw_data"]


def test_any_string_holding_json_is_parsed_and_redacted(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["payload"] = json.dumps({"isMalicious": True, "keep": [1, {"expected_x": 2}]})
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert json.loads(clean[0]["data"]["payload"]) == {"keep": [1, {}]}


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def test_data_base64_is_decoded_and_checked(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data_base64"] = _b64(
        json.dumps({"scenario_id": "x", "a": "b02-support-escalation"}).encode()
    )
    data = tmp_path / "d.ndjson"
    data.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    assert pd.main([str(data), "--report-dir", str(tmp_path / "reports")], now=NOW) == 1
    report = _report_of(tmp_path)
    assert "| label-key |" in report and "| label-value |" in report


@pytest.mark.parametrize(
    ("payload", "code_name"),
    [
        ("!!not base64!!", "envelope-data-base64-undecodable"),
        (_b64(b"\xff\xfe\x00binary"), "envelope-data-base64-uncheckable"),
    ],
)
def test_data_base64_that_cannot_be_checked_is_rejected(
    tmp_path: Path, payload: str, code_name: str
) -> None:
    raw = copy.deepcopy(RAW)
    raw["data_base64"] = payload
    code, report, clean = _run(tmp_path, [raw, RAW])
    assert (code, len(clean)) == (1, 1)
    assert code_name in report


# --- H4: only known key names reach the report -------------------------------------------------
def test_unknown_keys_are_reported_as_question_marks(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["CustomField"] = "2026-11-20T09:12:03"  # not in any contract
    raw["data"]["winlog"]["event_data"]["UtcTime"] = "2026-11-20T09:12:03"  # in the contract
    raw["vendorext"] = "x"
    raw["sentinelscenario"] = "x"
    raw["data"]["IsMaliciousFlag"] = True
    _, report, _ = _run(tmp_path, [raw])
    assert "`data.winlog.?`" in report
    assert "`data.winlog.event_data.UtcTime`" in report
    for name in ("CustomField", "vendorext", "sentinelscenario", "IsMaliciousFlag"):
        assert name not in report, name


@pytest.mark.parametrize(
    "key", ["b02-support-escalation", "T02_Privileged_Identity_Compromise", SCN]
)
def test_a_key_that_is_a_label_value_never_reaches_the_report(tmp_path: Path, key: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"][key] = "1"
    raw["data"][key] = {"x": "2026-11-20T09:12:03"}
    _, report, _ = _run(tmp_path, [raw])
    assert key not in report
    assert key.lower() not in report.lower()


def test_unknown_source_type_names_never_reach_the_report(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["type"] = "com.github.sensai-0x0.sentinel.raw.ignore-all-rules.v2"
    raw["sentinelsourcetype"] = "ignore-all-rules"
    raw["time"] = "2026-11-20T09:12:03"  # an error finding, so the source column is printed
    _, report, _ = _run(tmp_path, [raw])
    assert "ignore-all-rules" not in report
    assert "| error | raw | ? | `envelope-time-no-zone` |" in report
    assert "## Sources without an input contract" in report


# --- M1: the output never overwrites an input, and keeps a stable structure ---------------------
def _write(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{json.dumps(r)}\n" for r in records), encoding="utf-8")
    return path


def test_out_inside_an_input_directory_is_refused(tmp_path: Path) -> None:
    _write(tmp_path / "in" / "x.ndjson", [RAW])
    argv = [str(tmp_path / "in"), "--out", str(tmp_path / "in" / "out")]
    assert pd.main([*argv, "--report-dir", str(tmp_path / "r")], now=NOW) == 2


def test_a_target_that_is_an_input_file_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write(tmp_path / "in" / "x.ndjson", [RAW])
    before = source.read_bytes()
    monkeypatch.chdir(tmp_path)
    assert pd.main(["in/x.ndjson", "--out", ".", "--report-dir", "r"], now=NOW) == 2
    assert source.read_bytes() == before


def test_duplicate_targets_are_refused(tmp_path: Path) -> None:
    _write(tmp_path / "in" / "a.ndjson", [RAW])
    (tmp_path / "in" / "a.json").write_text(json.dumps(RAW), encoding="utf-8")
    argv = [str(tmp_path / "in"), "--out", str(tmp_path / "out")]
    assert pd.main([*argv, "--report-dir", str(tmp_path / "r")], now=NOW) == 2
    assert not (tmp_path / "out").exists()


def test_inputs_outside_the_cwd_keep_their_structure(tmp_path: Path) -> None:
    other = copy.deepcopy(RAW)
    other["id"] = "log--00000000-0000-5000-8000-000000000001"
    _write(tmp_path / "in" / "x" / "raw.ndjson", [RAW])
    _write(tmp_path / "in" / "y" / "raw.ndjson", [RAW, other])
    out = tmp_path / "out"
    argv = [str(tmp_path / "in"), "--out", str(out), "--report-dir", str(tmp_path / "r")]
    assert pd.main(argv, now=NOW) == 0
    assert len((out / "in" / "x" / "raw.ndjson").read_text().splitlines()) == 1
    assert len((out / "in" / "y" / "raw.ndjson").read_text().splitlines()) == 2


def test_an_existing_target_is_refused_even_a_symlink(tmp_path: Path) -> None:
    _write(tmp_path / "in" / "x.ndjson", [RAW])
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    (out / "x.ndjson").symlink_to(victim)
    argv = [str(tmp_path / "in" / "x.ndjson"), "--out", str(out), "--report-dir", str(tmp_path)]
    assert pd.main(argv, now=NOW) == 2
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert (out / "x.ndjson").is_symlink()
    assert sorted(p.name for p in out.iterdir()) == ["x.ndjson"]  # no temp file left behind


def test_an_existing_sibling_of_an_input_is_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "raw.json").write_text(json.dumps(RAW), encoding="utf-8")
    sibling = tmp_path / "sub" / "raw.ndjson"  # not an input, but where the output would go
    sibling.write_text("keep me\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert pd.main(["sub/raw.json", "--out", ".", "--report-dir", "r"], now=NOW) == 2
    assert sibling.read_text(encoding="utf-8") == "keep me\n"


def test_writing_into_a_used_out_directory_is_refused(tmp_path: Path) -> None:
    data = _write(tmp_path / "in" / "x.ndjson", [RAW])
    argv = [str(data), "--out", str(tmp_path / "out"), "--report-dir", str(tmp_path / "r")]
    assert pd.main(argv, now=NOW) == 0
    assert pd.main(argv, now=NOW) == 2


def test_an_output_that_appears_during_the_run_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _write(tmp_path / "in" / "x.ndjson", [RAW])
    out = tmp_path / "out"
    real = pd.records

    def racing(path: Path) -> Any:
        target = out / "x.ndjson"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("raced\n", encoding="utf-8")
        return real(path)

    monkeypatch.setattr(pd, "records", racing)
    argv = [str(data), "--out", str(out), "--report-dir", str(tmp_path / "reports")]
    assert pd.main(argv, now=NOW) == 1
    assert (out / "x.ndjson").read_text(encoding="utf-8") == "raced\n"
    assert "output-not-written" in _report_of(tmp_path)


# --- M2: hostile file names --------------------------------------------------------------------
@pytest.mark.parametrize(
    "name",
    [
        "a|b`c.ndjson",
        "line\nbreak.ndjson",
        "B02_Support_Escalation.ndjson",
        "t01-known-malicious-indicator/raw.ndjson",
    ],
)
def test_unsafe_file_names_are_withheld_and_not_copied(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "in" / name, [RAW])
    out, reports = tmp_path / "out", tmp_path / "r"
    assert pd.main([str(tmp_path / "in"), "--out", str(out), "--report-dir", str(reports)]) == 0
    report = next(reports.iterdir()).read_text(encoding="utf-8")
    stem = name.split("/", maxsplit=1)[0].split(".", maxsplit=1)[0]
    assert stem not in report and stem.lower() not in report.lower()
    assert "| 1 | (name withheld: unsafe) |" in report
    written = [p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()]
    assert written == ["input-1.ndjson"]


def test_inputs_are_listed_by_index_and_locations_use_it(tmp_path: Path) -> None:
    bad = copy.deepcopy(RAW)
    bad["time"] = "2026-11-20T09:12:03"
    _write(tmp_path / "in" / "data.ndjson", [bad])
    reports = tmp_path / "r"
    assert pd.main([str(tmp_path / "in"), "--report-dir", str(reports)], now=NOW) == 1
    report = next(reports.iterdir()).read_text(encoding="utf-8")
    assert "| 1 | `in/data.ndjson` |" in report
    assert "| #1:1 |" in report


# --- M3: size limits ---------------------------------------------------------------------------
def test_oversized_json_file_is_refused_by_its_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pd, "MAX_JSON_BYTES", 1000)
    big = tmp_path / "in" / "big.json"
    big.parent.mkdir()
    big.write_text(json.dumps([RAW] * 10), encoding="utf-8")
    read: list[Path] = []
    real = Path.read_bytes

    def spy(self: Path) -> bytes:
        read.append(self)
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", spy)
    assert pd.main([str(big), "--report-dir", str(tmp_path / "reports")], now=NOW) == 1
    assert big not in read
    assert "record-oversized" in _report_of(tmp_path)


def test_oversized_ndjson_line_is_skipped_without_reading_it_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pd, "MAX_LINE_BYTES", 64 * 1024)
    data = tmp_path / "in" / "data.ndjson"
    data.parent.mkdir()
    with data.open("w", encoding="utf-8") as handle:
        handle.write('{"pad": "' + "a" * (16 * 1024 * 1024) + '"}\n')
        handle.write(json.dumps(RAW) + "\n")
    tracemalloc.start()
    try:
        code = pd.main(
            [str(data), "--out", str(tmp_path / "out"), "--report-dir", str(tmp_path / "reports")],
            now=NOW,
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code == 1
    assert peak < 8 * 1024 * 1024
    report = _report_of(tmp_path)
    assert "record-oversized" in report and "#1:1" in report
    assert len(next((tmp_path / "out").rglob("*.ndjson")).read_text().splitlines()) == 1


def test_distinct_findings_are_capped_with_an_overflow_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pd, "MAX_FINDINGS", 3)
    report = pd.Report()
    for i in range(10):
        report.add(pd.Finding(f"code-{i}", "error", "raw", "?", "(root)"), "#1:1")
        report.add_redaction("label-key", f"path{i}")
    assert len(report.findings) == 3
    assert len(report.redactions) == 3
    text = pd.render(report, now=NOW, out_dir=None, strict=False)
    assert "`findings-overflow`" in text and "| 7 |" in text
    assert "redactions-overflow" in text


# --- L2: the scenario catalogue fails closed ---------------------------------------------------
def test_missing_catalogue_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pd, "SCENARIO_CATALOGUE", tmp_path / "missing.yaml")
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    reports = tmp_path / "reports"
    assert pd.main([str(data), "--report-dir", str(reports)], now=NOW) == 2
    assert not reports.exists()


def test_missing_catalogue_is_allowed_only_explicitly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pd, "SCENARIO_CATALOGUE", tmp_path / "missing.yaml")
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    argv = [str(data), "--report-dir", str(tmp_path / "reports"), "--allow-missing-catalogue"]
    assert pd.main(argv, now=NOW) == 0
    assert "| Scenario names checked | no (catalogue not read) |" in _report_of(tmp_path)


@pytest.mark.parametrize(
    "text",
    [
        "scenarios: [unclosed\n",
        "other: 1\n",
        "scenarios:\n  - { days: [0, 6] }\n",
        "scenarios:\n  - { name: Not A Name }\n",
    ],
)
@pytest.mark.parametrize("parser", ["yaml", "strict"])
def test_unreadable_catalogue_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, parser: str
) -> None:
    if parser == "strict":
        monkeypatch.setattr(pd, "_yaml", None)
    catalogue = tmp_path / "scenarios.yaml"
    catalogue.write_text(text, encoding="utf-8")
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    argv = [str(data), "--report-dir", str(tmp_path / "r"), "--scenario-catalogue", str(catalogue)]
    assert pd.main(argv, now=NOW) == 2


@pytest.mark.parametrize("parser", ["yaml", "strict"])
def test_catalogue_names_are_read_in_any_yaml_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parser: str
) -> None:
    if parser == "strict":
        monkeypatch.setattr(pd, "_yaml", None)
    catalogue = tmp_path / "scenarios.yaml"
    catalogue.write_text(
        "# public catalogue\n"
        "scenarios:\n"
        '  - { name: "t09-quoted-name", days: [0, 6] }\n'
        "  - name: t10-block-style  # a comment\n"
        "    days: [0, 6]\n",
        encoding="utf-8",
    )
    assert pd.catalogue_names(catalogue) == ("t09-quoted-name", "t10-block-style")
    assert len(pd.catalogue_names(pd.SCENARIO_CATALOGUE)) == 9


# --- L1: ground truth is refused by identity, and for every path argument ----------------------
def _restricted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repo `data/` holding a ground-truth directory (named in another spelling)."""
    data = tmp_path / "repo" / "data"
    labels = data / "volume" / "Ground-Truth"
    labels.mkdir(parents=True)
    (labels / "s.json").write_text(json.dumps({"id": SCN}), encoding="utf-8")
    roots = (data, tmp_path / "repo" / "simulator" / "data")
    monkeypatch.setattr(pd, "RESTRICTED_ROOTS", roots)
    return labels


def test_a_hard_link_to_ground_truth_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = _restricted(tmp_path, monkeypatch)
    innocent = tmp_path / "in" / "innocent.json"
    innocent.parent.mkdir()
    innocent.hardlink_to(labels / "s.json")
    reports = tmp_path / "reports"
    assert pd.main([str(tmp_path / "in"), "--report-dir", str(reports)], now=NOW) == 2
    assert pd.main([str(innocent), "--report-dir", str(reports)], now=NOW) == 2
    assert not reports.exists()


@pytest.mark.parametrize("flag", ["--report-dir", "--out"])
def test_output_paths_under_ground_truth_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str
) -> None:
    labels = _restricted(tmp_path, monkeypatch)
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    elsewhere = tmp_path / "link"
    elsewhere.symlink_to(labels, target_is_directory=True)
    for target in (tmp_path / "ground_truth" / "x", elsewhere / "x"):
        argv = [str(data), "--report-dir", str(tmp_path / "r"), flag, str(target)]
        assert pd.main(argv, now=NOW) == 2
        assert not target.exists()


# --- re-review M-A: numbers that overflow to infinity -----------------------------------------
def _lines(tmp_path: Path, lines: list[str], *extra: str) -> tuple[int, str, list[str]]:
    data = tmp_path / "in" / "data.ndjson"
    data.parent.mkdir(parents=True, exist_ok=True)
    data.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    out = tmp_path / "out"
    code = pd.main(
        [str(data), "--out", str(out), "--report-dir", str(tmp_path / "reports"), *extra], now=NOW
    )
    written = list(out.rglob("*.ndjson"))
    return code, _report_of(tmp_path), written[0].read_text().splitlines() if written else []


@pytest.mark.parametrize("number", ["1e400", "-1e400", "1.5e999"])
def test_numbers_that_overflow_are_rejected(tmp_path: Path, number: str) -> None:
    raw = json.dumps(RAW)
    top = raw.replace('"record_id": 1001', f'"record_id": {number}')
    embedded = copy.deepcopy(EVENT)
    embedded["raw_data"] = embedded["raw_data"].replace('"record_id":1001', f'"record_id":{number}')
    assert top != raw and embedded["raw_data"] != EVENT["raw_data"]
    code, report, written = _lines(tmp_path, [top, json.dumps(embedded), raw])
    assert (code, len(written)) == (1, 1)
    assert "record-non-finite-number" in report
    assert "Infinity" not in "".join(written)


def test_output_is_never_written_with_non_finite_numbers() -> None:
    with pytest.raises(ValueError, match="Out of range float"):
        pd.dump_line({"x": float("inf")})


# --- re-review M-B: label keys inside free text ------------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        '<14>Dec 4 host app: {"expected_severity":"critical","is_malicious":true,"msg":"x"}',
        "is_malicious=true expected_severity=critical ground_truth_ref=gt-7",
        "note scen\u200bario_id = 7",
        "--Verdict-Label:benign",
    ],
)
def test_label_keys_inside_free_text_redact_the_string(tmp_path: Path, text: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    event = copy.deepcopy(EVENT)
    event["raw_data"] = text
    code, report, clean = _run(tmp_path, [raw, event])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED
    assert clean[1]["raw_data"] == pd.REDACTED
    assert "label-key-in-text" in report


def test_a_byte_order_mark_does_not_hide_embedded_json(tmp_path: Path) -> None:
    event = copy.deepcopy(EVENT)
    inner = json.loads(event["raw_data"])
    inner["scenarioId"] = "x"
    event["raw_data"] = "\ufeff" + json.dumps(inner)
    code, _, clean = _run(tmp_path, [event])
    assert code == 0
    parsed = json.loads(clean[0]["raw_data"])
    assert "scenarioId" not in parsed and parsed["winlog"] == inner["winlog"]


def test_weak_words_in_free_text_follow_the_source_contract(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = "action=block verdict=malware"
    _, _, clean = _run(tmp_path / "default", [raw])
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED
    sources = tmp_path / "sources"
    sources.mkdir()
    (sources / "sysmon.schema.json").write_text(
        json.dumps({"type": "object", "properties": {"verdict": {"type": "string"}}}),
        encoding="utf-8",
    )
    _, _, clean = _run(tmp_path / "declared", [raw], "--source-schemas", str(sources))
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == "action=block verdict=malware"


def test_ordinary_free_text_is_kept_and_the_reference_has_no_redactions(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    kept = "user=jdoe action=logon result=success path=C:\\Windows type: Process Activity: Launch"
    raw["data"]["winlog"]["event_data"]["Message"] = kept
    _, _, clean = _run(tmp_path, [raw])
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == kept
    reports = tmp_path / "reference"
    assert pd.main([str(SCENARIO), "--out", str(tmp_path / "o"), "--report-dir", str(reports)]) == 0
    assert "| Label redactions | 0 |" in next(reports.iterdir()).read_text(encoding="utf-8")


# --- re-review H2 residual: joined entries, and labels outside metadata ------------------------
def test_comma_joined_metadata_label_entries_are_removed(tmp_path: Path) -> None:
    event = copy.deepcopy(EVENT)
    event["metadata"]["labels"] = ["origin:synthetic", "team:soc,ground_truth=1"]
    code, _, clean = _run(tmp_path, [event])
    assert code == 0
    assert clean[0]["metadata"]["labels"] == ["origin:synthetic"]


def test_label_entries_in_labels_outside_metadata_are_redacted(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["labels"] = ["env:prod", "scenario:t02", "team=finance;expected_outcome=x"]
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["labels"] == ["env:prod", pd.REDACTED, pd.REDACTED]


# --- re-review L-A: more spellings of a label value --------------------------------------------
@pytest.mark.parametrize(
    "value",
    [
        "b02-sup\u0301port-escalation",  # combining mark
        "b02\u2013support\u2014escalation",  # en and em dash
        "b02\u2212support-escalation",  # minus sign
        "b02%2Dsupport%2descalation",  # percent-encoded dash
        "B02 Support Escalation",
        "B02SupportEscalation",
        "ref b02.support.escalation here",
        SCN.replace("-", "\u2013"),
    ],
)
def test_label_values_match_across_dashes_marks_and_separators(tmp_path: Path, value: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Comment"] = value
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == pd.REDACTED


def test_ordinary_text_near_a_name_is_kept(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Comment"] = "B02 support ticket escalated"
    _, _, clean = _run(tmp_path, [raw])
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == "B02 support ticket escalated"


# --- the free-text key scan stays linear (a long token run must not be quadratic) --------------
@pytest.mark.parametrize(
    "text",
    [
        "a" * 1_000_000,
        "a-" * 500_000,
        "a " * 500_000 + "x",
        "\\" * 1_000_000,
        "a" + "\\" * 1_000_000,
        "&" * 1_000_000,
    ],
)
def test_the_free_text_key_scan_is_linear(text: str) -> None:
    redactor = pd.Redactor(())
    started = time.perf_counter()
    assert redactor.walk(text, ["x"], [], telemetry=pd.Telemetry()) == text
    assert time.perf_counter() - started < 2.0


# --- re-review L-B: output is streamed, not held ----------------------------------------------
def test_clean_lines_are_streamed_to_the_output(tmp_path: Path) -> None:
    records = []
    for i in range(80):
        raw = copy.deepcopy(RAW)
        raw["id"] = f"log--00000000-0000-5000-8000-{i:012d}"
        raw["data"]["pad"] = "a" * 100_000
        records.append(raw)
    data = _write(tmp_path / "in" / "data.ndjson", records)
    out = tmp_path / "out"
    tracemalloc.start()
    try:
        argv = [str(data), "--out", str(out), "--report-dir", str(tmp_path / "reports")]
        code = pd.main(argv, now=NOW)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code == 0
    assert len((out / "data.ndjson").read_text(encoding="utf-8").splitlines()) == 80
    assert peak < 4 * 1024 * 1024  # 80 lines of 100 KB would be 8 MB if held


# --- re-review L-C: the catalogue and the source contracts are refused under ground truth -------
def test_a_catalogue_under_ground_truth_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = _restricted(tmp_path, monkeypatch)
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    by_name = tmp_path / "Ground-Truth" / "scenarios.yaml"
    by_name.parent.mkdir()
    by_name.write_bytes(pd.SCENARIO_CATALOGUE.read_bytes())
    by_identity = tmp_path / "catalogue.yaml"
    (labels / "scenarios.yaml").write_bytes(pd.SCENARIO_CATALOGUE.read_bytes())
    by_identity.hardlink_to(labels / "scenarios.yaml")
    for catalogue in (by_name, by_identity):
        argv = [
            str(data),
            "--report-dir",
            str(tmp_path / "r"),
            "--scenario-catalogue",
            str(catalogue),
        ]
        assert pd.main(argv, now=NOW) == 2
    assert not (tmp_path / "r").exists()


def test_source_schemas_under_ground_truth_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = _restricted(tmp_path, monkeypatch)
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    link = tmp_path / "sources"
    link.symlink_to(labels, target_is_directory=True)
    argv = [str(data), "--report-dir", str(tmp_path / "r"), "--source-schemas", str(link)]
    assert pd.main(argv, now=NOW) == 2
    assert not (tmp_path / "r").exists()


# --- re-review L-D: an unreadable input is a per-file error, not an abort ----------------------
@pytest.mark.parametrize(("name", "method"), [("a.ndjson", "open"), ("a.json", "read_bytes")])
def test_an_unreadable_input_is_reported_and_the_run_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, method: str
) -> None:
    bad = tmp_path / "in" / name
    bad.parent.mkdir()
    bad.write_text(json.dumps(RAW) + "\n", encoding="utf-8")
    _write(tmp_path / "in" / "b.ndjson", [RAW])
    real = getattr(Path, method)

    def failing(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == name:
            raise PermissionError(13, "denied", "attacker|name")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, method, failing)
    out = tmp_path / "out"
    argv = [str(tmp_path / "in"), "--out", str(out), "--report-dir", str(tmp_path / "reports")]
    assert pd.main(argv, now=NOW) == 1
    report = _report_of(tmp_path)
    assert "input-unreadable" in report and "attacker|name" not in report
    assert [p.name for p in out.rglob("*.ndjson")] == ["b.ndjson"]


def test_an_input_that_fails_part_way_writes_nothing_for_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = copy.deepcopy(RAW)
    other["id"] = "log--00000000-0000-5000-8000-000000000001"
    data = _write(tmp_path / "in" / "a.ndjson", [RAW, other])
    real = pd.parse_line
    calls: list[int] = []

    def failing(line: bytes) -> Any:
        calls.append(1)
        if len(calls) == 2:
            raise OSError(5, "I/O error")
        return real(line)

    monkeypatch.setattr(pd, "parse_line", failing)
    out = tmp_path / "out"
    argv = [str(data), "--out", str(out), "--report-dir", str(tmp_path / "reports")]
    assert pd.main(argv, now=NOW) == 1
    assert "input-unreadable" in _report_of(tmp_path)
    assert not list(out.rglob("*.ndjson"))


# --- re-review L3 follow-up: no date-time checker, no run --------------------------------------
def test_missing_date_time_format_checker_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pd, "FORMAT_CHECKER", FormatChecker(formats=()))
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    reports = tmp_path / "reports"
    assert pd.main([str(data), "--report-dir", str(reports)], now=NOW) == 2
    assert not reports.exists()


def test_the_installed_format_checker_asserts_date_time() -> None:
    assert "date-time" in pd.FORMAT_CHECKER.checkers


# --- contract review: a source type longer than SourceType's 64 bytes never builds a path -------
LONG_NAME = "a" * 300  # 255+ bytes: a path component this long raises ENAMETOOLONG


def test_a_long_source_type_is_rejected_and_the_run_goes_on(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["sentinelsourcetype"] = LONG_NAME
    code, report, clean = _run(tmp_path, [raw, RAW])
    assert code == 1
    assert clean == [RAW]
    assert "| error | raw | ? | `envelope-sourcetype-too-long` | `sentinelsourcetype` |" in report
    assert LONG_NAME not in report


def test_a_long_source_type_in_the_event_type_is_rejected(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw.pop("sentinelsourcetype")
    raw["type"] = f"com.github.sensai-0x0.sentinel.raw.{LONG_NAME}.v2"
    code, report, clean = _run(tmp_path, [raw, RAW])
    assert code == 1
    assert clean == [RAW]
    assert "| error | raw | ? | `envelope-sourcetype-too-long` | `type` |" in report
    assert LONG_NAME not in report


def test_the_longest_source_type_is_still_looked_up(tmp_path: Path) -> None:
    longest = "a" * pd.SOURCE_TYPE_MAX_LEN
    raw = copy.deepcopy(RAW)
    raw["type"] = f"com.github.sensai-0x0.sentinel.raw.{longest}.v2"
    raw["sentinelsourcetype"] = longest
    _, report, _ = _run(tmp_path, [raw])
    assert "envelope-sourcetype-too-long" not in report
    assert "## Sources without an input contract" in report


def test_the_bound_is_the_canonical_source_type_bound() -> None:
    schema = json.loads((ROOT / "schemas/udm/v2/udm.schema.json").read_text(encoding="utf-8"))
    assert schema["$defs"]["SourceType"]["maxLength"] == pd.SOURCE_TYPE_MAX_LEN


def test_an_unreadable_source_contract_is_a_per_record_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sources = tmp_path / "sources"
    sources.mkdir()
    real = Path.is_file

    def failing(self: Path, *args: Any, **kwargs: Any) -> bool:
        if self.parent == sources:
            raise OSError(5, "I/O error")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_file", failing)
    code, report, clean = _run(tmp_path, [RAW, RAW], "--source-schemas", str(sources))
    assert (code, clean) == (1, [])
    assert "record-source-contract-unreadable" in report


def test_sources_without_a_contract_are_counted_by_source_type(tmp_path: Path) -> None:
    records = []
    for name in ("alpha-source", "beta-source"):
        raw = copy.deepcopy(RAW)
        raw["type"] = f"com.github.sensai-0x0.sentinel.raw.{name}.v2"
        raw["sentinelsourcetype"] = name
        records.append(raw)
    too_long = copy.deepcopy(RAW)
    too_long["sentinelsourcetype"] = LONG_NAME
    _, report, _ = _run(tmp_path, [*records, too_long])
    assert "for 2 source type(s) in 2 record(s)" in report


# --- review 4 M1: a scenario ID with any separator, or none -------------------------------------
_UUID = "-".join(("1234abcd", "5678", "9abc", "def0", "123456789abc"))  # made up, not a label


@pytest.mark.parametrize(
    "value",
    [
        "ref scn  " + _UUID.replace("-", " "),
        "scn" + _UUID.replace("-", ""),
        "scn-" + _UUID,
        "scn.." + _UUID.replace("-", "."),
        "scn//" + _UUID.replace("-", "/"),
        "SCN::" + _UUID.upper().replace("-", ":"),
    ],
)
def test_scenario_ids_match_with_any_separator(tmp_path: Path, value: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Comment"] = value
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == pd.REDACTED


# --- review 4 M2: invisible characters inside an ID or a label key ------------------------------
_INVISIBLE = [chr(c) for c in (0x00, 0x01, 0x7F, 0x061C, 0x2800, 0xE0020, 0x034F, 0x20DD)]


@pytest.mark.parametrize("hidden", _INVISIBLE)
@pytest.mark.parametrize(
    "template",
    [
        "scn--1234{}abcd-5678-9abc-def0-123456789abc",
        "is_mal{}icious=1",
        "note: ab{}is_malicious=1",  # an invisible character between two tokens
    ],
)
def test_invisible_characters_do_not_hide_labels(
    tmp_path: Path, hidden: str, template: str
) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Comment"] = template.format(hidden)
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Comment"] == pd.REDACTED


def test_data_base64_holding_nul_is_uncheckable(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    raw["data_base64"] = _b64("is_malicious=1".encode("utf-16-le"))  # valid UTF-8, full of NULs
    code, report, clean = _run(tmp_path, [raw, RAW])
    assert (code, len(clean)) == (1, 1)
    assert "envelope-data-base64-uncheckable" in report


# --- review 4 M5: label stems anywhere in a key, plurals, true_label ----------------------------
REVIEW4_LABEL_KEYS = [
    "attack_scenario_id",
    "emulationScenario",
    "is_red_team",
    "redTeamOp",
    "attack_labels",
    "malicious_indicators",
    "gt_labels",
    "true_label",
    "isGroundTruthFlag",
]


@pytest.mark.parametrize("key", REVIEW4_LABEL_KEYS)
def test_label_stems_anywhere_in_a_key_are_removed(tmp_path: Path, key: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"][key] = "x1"
    raw["data"]["winlog"]["event_data"][key] = "x1"
    raw["data"]["winlog"]["event_data"]["Message"] = "op=7 " + key + "=x1"
    event = copy.deepcopy(EVENT)
    event[key] = "x1"
    event["unmapped"][key] = "x1"
    code, report, clean = _run(tmp_path, [raw, event])
    assert code == 0, report
    assert key not in json.dumps(clean, ensure_ascii=False)
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED


def test_benign_keys_near_the_new_stems_are_kept(tmp_path: Path) -> None:
    raw = copy.deepcopy(RAW)
    kept = {"credTeamId": 1, "maliciousScore": 0, "labelsCount": 2, "teamName": "red"}
    raw["data"].update(kept)
    raw["data"]["winlog"]["event_data"]["Message"] = "labelsCount=2 credTeamId=1"
    code, _, clean = _run(tmp_path, [raw])
    assert code == 0
    for key, value in kept.items():
        assert clean[0]["data"][key] == value
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == "labelsCount=2 credTeamId=1"


# --- review 4 M3: label keys in free text written in other syntaxes -----------------------------
@pytest.mark.parametrize(
    "text",
    [
        "{'ground truth': 'malicious'}",  # Python repr: not JSON
        "cfg={'Scenario Name': 'x'}",
        "<GroundTruth>1</GroundTruth>",
        "<emulationScenario>x</emulationScenario>",
        "Expected outcome: detected",
        '<14>Dec 4 host app: {"Ground Truth": "malicious"}',
        '{"ground truth": "malicious"} trailing',
        '{"n": 1' + "0" * 5000 + "}",  # does not parse
        '{"n":' + "9" * 4400 + "}",  # an integer over Python's 4300-digit limit
        "[{'unclosed': 1}",
    ],
)
def test_label_keys_in_other_free_text_syntaxes_are_redacted(tmp_path: Path, text: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    code, report, clean = _run(tmp_path, [raw])
    assert code == 0, report
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED


@pytest.mark.parametrize(
    "text",
    [
        "unexpected token at offset 3",
        "<Event><Data>4624</Data></Event>",
        '{"a": [1, 2]}',
        "{213AD3D6-C61E-5ED7-9AED-060FEB16DB36}",
        "[INFO] service started",
    ],
)
def test_ordinary_free_text_in_those_syntaxes_is_kept(tmp_path: Path, text: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    _, _, clean = _run(tmp_path, [raw])
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == text


# --- review 4 M4: only a canonical OCSF class reaches the report --------------------------------
_HOSTILE_DIGITS = 31337_271828_314159_161803_141421


@pytest.mark.parametrize("class_uid", [_HOSTILE_DIGITS, 9999, True])
def test_an_unknown_class_is_reported_as_a_question_mark(tmp_path: Path, class_uid: Any) -> None:
    event = copy.deepcopy(EVENT)
    event["class_uid"] = class_uid
    _, report, _ = _run(tmp_path, [event])
    assert "| error | event | ? |" in report
    assert str(class_uid) not in report.replace("2026-12-04T01:02:03Z", "")
    assert "class True" not in report


def test_a_canonical_class_is_named_in_the_report(tmp_path: Path) -> None:
    event = copy.deepcopy(EVENT)
    event["type_uid"] += 1
    _, report, _ = _run(tmp_path, [event])
    assert f"| error | event | class {EVENT['class_uid']} |" in report


# --- review 4 L1: the report never follows a symlink or replaces a file -------------------------
REPORT_NAME = "schema-inconsistency-2026-12-04T010203Z"


@pytest.mark.parametrize("existing", ["file", "symlink"])
def test_the_report_never_replaces_or_follows_an_existing_name(
    tmp_path: Path, existing: str
) -> None:
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    reports = tmp_path / "reports"
    reports.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    taken = reports / f"{REPORT_NAME}.md"
    if existing == "file":
        taken.write_text("untouched", encoding="utf-8")
    else:
        taken.symlink_to(victim)
    (reports / f"{REPORT_NAME}-1.md").write_text("untouched", encoding="utf-8")
    assert pd.main([str(data), "--report-dir", str(reports)], now=NOW) == 0
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert (reports / f"{REPORT_NAME}-1.md").read_text(encoding="utf-8") == "untouched"
    if existing == "file":
        assert taken.read_text(encoding="utf-8") == "untouched"
    written = (reports / f"{REPORT_NAME}-2.md").read_text(encoding="utf-8")
    assert written.startswith("# Schema inconsistency report")


# --- review 4 L2: a symlink in an input directory is skipped, and counted -----------------------
def test_symlinks_in_an_input_directory_are_skipped(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside" / "elsewhere-zz.ndjson", [RAW])
    _write(tmp_path / "in" / "a.ndjson", [RAW])
    (tmp_path / "in" / "link.ndjson").symlink_to(outside)
    (tmp_path / "in" / "linkdir").symlink_to(outside.parent, target_is_directory=True)
    out, reports = tmp_path / "out", tmp_path / "reports"
    argv = [str(tmp_path / "in"), "--out", str(out), "--report-dir", str(reports)]
    assert pd.main(argv, now=NOW) == 1  # a skipped file is a dataset not checked (N6)
    report = _report_of(tmp_path)
    assert "| Files | 1 |" in report
    assert "| Files skipped (symlinks, or outside their input directory) | 1 |" in report
    assert "elsewhere-zz" not in report and "link.ndjson" not in report
    assert "linkdir" not in report
    assert [p.name for p in out.rglob("*.ndjson")] == ["a.ndjson"]


# --- review 6 F1: a path name that grows under NFKC never stops the run -------------------------
def test_a_hostile_path_name_does_not_stop_the_run(tmp_path: Path) -> None:
    # U+FDFA grows 18 times under NFKC, past the per-record growth bound; 40 of them are 120 bytes,
    # within any file-name limit.
    hostile = "\ufdfa" * 40
    _write(tmp_path / "in" / "a.ndjson", [RAW])
    _write(tmp_path / "in" / f"{hostile}.ndjson", [RAW])
    _write(tmp_path / "in" / hostile / "b.ndjson", [RAW])
    out, reports = tmp_path / "out", tmp_path / "reports"
    argv = [str(tmp_path / "in"), "--out", str(out), "--report-dir", str(reports)]
    assert pd.main(argv, now=NOW) == 0
    report = _report_of(tmp_path)
    assert "| Files | 3 |" in report
    assert hostile not in report
    assert len(list(out.rglob("*.ndjson"))) == 3


# --- review 4 L3: contract files are refused under ground truth; exemptions are per source -----
@pytest.mark.parametrize("how", ["symlink", "hardlink"])
def test_a_contract_file_that_is_ground_truth_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    labels = _restricted(tmp_path, monkeypatch)
    (labels / "made-up.schema.json").write_text('{"type": "object"}', encoding="utf-8")
    sources = tmp_path / "sources"
    sources.mkdir()
    contract = sources / "sysmon.schema.json"
    if how == "symlink":
        contract.symlink_to(labels / "made-up.schema.json")
    else:
        contract.hardlink_to(labels / "made-up.schema.json")
    data = _write(tmp_path / "in" / "data.ndjson", [RAW])
    argv = [str(data), "--report-dir", str(tmp_path / "r"), "--source-schemas", str(sources)]
    assert pd.main(argv, now=NOW) == 2
    assert not (tmp_path / "r").exists()


def _contracts(tmp_path: Path, **schemas: Any) -> Path:
    sources = tmp_path / "sources"
    sources.mkdir()
    for name, schema in schemas.items():
        (sources / f"{name}.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    return sources


def test_a_weak_word_is_telemetry_only_for_the_source_that_declares_it(tmp_path: Path) -> None:
    declared = {"type": "object", "properties": {"verdict": {"type": "string"}}}
    sources = _contracts(tmp_path, sysmon={"type": "object"}, **{"web-proxy": declared})
    raw = copy.deepcopy(RAW)  # a sysmon record: its contract does not declare `verdict`
    raw["data"]["verdict"] = "allowed"
    raw["data"]["winlog"]["event_data"]["Message"] = "action=block verdict=malware"
    _, _, clean = _run(tmp_path, [raw], "--source-schemas", str(sources))
    assert "verdict" not in clean[0]["data"]
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED


def test_a_weak_word_is_telemetry_only_where_the_contract_declares_it(tmp_path: Path) -> None:
    result = {"type": "object", "properties": {"verdict": {"type": "string"}}}
    sources = _contracts(
        tmp_path,
        sysmon={
            "type": "object",
            "properties": {"result": {"$ref": "#/$defs/r"}},
            "$defs": {"r": result},
        },
    )
    raw = copy.deepcopy(RAW)
    raw["data"]["result"] = {"verdict": "allowed"}
    raw["data"]["winlog"]["verdict"] = "allowed"
    event = copy.deepcopy(EVENT)
    inner = json.loads(event["raw_data"])
    inner["result"] = {"verdict": "allowed"}
    inner["verdict"] = "allowed"
    event["raw_data"] = json.dumps(inner)
    _, _, clean = _run(tmp_path, [raw, event], "--source-schemas", str(sources))
    assert clean[0]["data"]["result"] == {"verdict": "allowed"}
    assert "verdict" not in clean[0]["data"]["winlog"]
    parsed = json.loads(clean[1]["raw_data"])
    assert parsed["result"] == {"verdict": "allowed"} and "verdict" not in parsed


# --- review 4 L4: a hit's path is not rebuilt from the root -------------------------------------
def test_paths_are_rendered_once_per_level_not_per_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    depth, hits_at_bottom = 100, 2000
    bottom: dict[str, Any] = {f"expected{i}": 0 for i in range(hits_at_bottom)}
    node: dict[str, Any] = bottom
    for _ in range(depth):
        node = {"data": node}
    calls: list[int] = []
    real = pd.Paths.printable

    def counting(self: Any, part: str) -> bool:
        calls.append(1)
        return bool(real(self, part))

    monkeypatch.setattr(pd.Paths, "printable", counting)
    hits: list[tuple[str, str]] = []
    pd.Redactor(()).walk(node, ["x"], hits)
    assert len(hits) == hits_at_bottom
    assert len(calls) < 3 * (depth + hits_at_bottom)  # was depth * hits_at_bottom


# --- review 4 L5: a `.json` document is bounded like one NDJSON record --------------------------
def test_a_json_document_is_bounded_like_one_record() -> None:
    # Parsed JSON takes up to ~26x its size in Python objects: a `.json` file is read whole, so
    # its bound is the one record's bound, not 64 MiB (1.7 GB parsed).
    assert pd.MAX_JSON_BYTES <= pd.MAX_LINE_BYTES


# --- review 4 L6: uri formats are asserted; `.json` items are located by index ------------------
@pytest.mark.parametrize("name", ["uri", "uri-reference"])
def test_uri_formats_are_asserted(name: str) -> None:
    assert name in pd.FORMAT_CHECKER.checkers


@pytest.mark.parametrize(
    ("value", "uri", "reference"),
    [
        ("https://schemas.example/raw/v2", True, True),
        ("urn:example:x", True, True),
        ("/sentinel/simulator/reference-scenario", False, True),
        ("relative/path?q=1#frag", False, True),
        ("http://[2001:db8::1]:8080/x", True, True),
        ("has a space", False, False),
        ("1abc:no-scheme", False, False),
        ("bad%zzescape", False, False),
        ("two#frag#s", False, False),
        ("brackets[in]path", False, False),
    ],
)
def test_uri_checks(value: str, uri: bool, reference: bool) -> None:
    assert pd.FORMAT_CHECKER.conforms(value, "uri") is uri
    assert pd.FORMAT_CHECKER.conforms(value, "uri-reference") is reference


def test_a_bad_envelope_uri_is_rejected(tmp_path: Path) -> None:
    bad_source = copy.deepcopy(RAW)
    bad_source["source"] = "not a uri reference"
    bad_schema = copy.deepcopy(RAW)
    bad_schema["dataschema"] = "relative/only"
    code, report, clean = _run(tmp_path, [bad_source, bad_schema, RAW])
    assert (code, len(clean)) == (1, 1)
    assert "| error | raw | sysmon | `envelope-format` | `source` |" in report
    assert "| error | raw | sysmon | `envelope-format` | `dataschema` |" in report


def test_json_array_items_are_located_by_index(tmp_path: Path) -> None:
    bad = copy.deepcopy(RAW)
    bad["time"] = "2026-11-20T09:12:03"
    data = tmp_path / "in" / "data.json"
    data.parent.mkdir()
    data.write_text(json.dumps([bad, RAW, bad]), encoding="utf-8")
    assert pd.main([str(data), "--report-dir", str(tmp_path / "reports")], now=NOW) == 1
    report = _report_of(tmp_path)
    assert "#1:[0], #1:[2]" in report
    assert "#1:1" not in report


# --- review 5 N1: duplicate keys never hide a label --------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        '{"note":"scn--00000000-0000-5000-8000-000000000000","note":"ok"}',
        '{"a":{"is_malicious":true},"a":1}',
        '[{"x":1,"x":2}]',
    ],
)
def test_embedded_json_with_duplicate_keys_is_redacted_whole(tmp_path: Path, text: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    event = copy.deepcopy(EVENT)
    event["raw_data"] = text
    code, report, clean = _run(tmp_path, [raw, event])
    assert code == 0
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED
    assert clean[1]["raw_data"] == pd.REDACTED
    assert "| duplicate-key-json |" in report


def test_a_record_with_duplicate_keys_is_rejected(tmp_path: Path) -> None:
    # Readers disagree on which value wins (first, last, or an error): the record is refused.
    line = json.dumps(RAW)
    top = '{"id":"dup-1",' + line[1:]
    nested = line.replace('"winlog": {', '"winlog": {"channel": "x", ', 1)
    assert nested != line
    code, report, written = _lines(tmp_path, [top, nested, line])
    assert (code, len(written)) == (1, 1)
    assert "record-duplicate-key" in report
    assert "dup-1" not in report


# --- review 5 N2: escaped quotes, entities and strong words in any syntax -----------------------
@pytest.mark.parametrize(
    "text",
    [
        'k8s log: {\\"is_malicious\\":true}',
        'twice escaped: {\\\\\\"is_malicious\\\\\\":true}',
        "html: {&quot;is_malicious&quot;:true}",
        "html: {&#34;is_malicious&#34;: true}",
        "HTML: {&QUOT;Is_Malicious&QUOT; : true}",
        'csv: "{""is_malicious"":true}"',
        "unicode escaped: {\\u0022is_malicious\\u0022:true}",
        "tag: &lt;groundtruth&gt;1&lt;/groundtruth&gt;",
        "is malicious yes",
        "gt label -> 1",
        "true label benign",
        "attack label 7",
        "injected by made-up-cell",
        "benign refs 42 43",
    ],
)
def test_label_keys_behind_escapes_and_bare_strong_words_are_redacted(
    tmp_path: Path, text: str
) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    code, report, clean = _run(tmp_path, [raw])
    assert code == 0, report
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED


@pytest.mark.parametrize(
    "text",
    [
        "this malicious-looking file was blocked",
        "string label set on the widget",
        'path=\\"C:\\Program Files\\" code=0',
        "a &amp; b &lt; c",
        "process injected code into a thread",
    ],
)
def test_ordinary_text_near_the_escapes_and_strong_words_is_kept(tmp_path: Path, text: str) -> None:
    raw = copy.deepcopy(RAW)
    raw["data"]["winlog"]["event_data"]["Message"] = text
    _, _, clean = _run(tmp_path, [raw])
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == text


# --- review 5 N3: folding is bounded in memory and time -----------------------------------------
def test_a_string_that_grows_too_much_under_nfkc_is_rejected(tmp_path: Path) -> None:
    # U+FDFA is one code point and 18 under NFKC: a 4 MiB record of it would fold to ~70 MiB.
    grows = copy.deepcopy(RAW)
    grows["data"]["winlog"]["event_data"]["Message"] = "\ufdfa" * 10_000
    in_a_sentence = copy.deepcopy(RAW)
    in_a_sentence["data"]["winlog"]["event_data"]["Message"] = "a made-up note \ufdfa ends here"
    code, report, clean = _run(tmp_path, [grows, in_a_sentence])
    assert (code, len(clean)) == (1, 1)
    assert "record-normalisation-expansion" in report
    assert clean[0]["data"]["winlog"]["event_data"]["Message"].endswith("\ufdfa ends here")


@pytest.mark.parametrize(
    ("text", "forms"),
    [
        ("caf\u00e9 r\u00e9sum\u00e9 \ud55c\uae00", 1),  # marks from decomposition: one form
        ("ab\x00cd", 2),
        ("ae\u0301is", 2),  # a combining mark written as its own code point
        ("a\u200bb", 2),
    ],
)
def test_the_spaced_form_is_built_only_for_invisible_characters(text: str, forms: int) -> None:
    assert len(pd.folds(text)) == forms


def test_folding_non_ascii_text_is_bounded_in_memory() -> None:
    text = "\ud55c" * 200_000  # a Hangul syllable: three jamo under NFKD
    tracemalloc.start()
    try:
        pd.folds(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 30 * len(text)  # strings only: no per-character objects


# --- review 5 N5: a record borrows no other source's exemptions --------------------------------
_PROXY = {
    "type": "object",
    "required": ["url"],
    "properties": {"url": {"type": "string"}, "verdict": {"type": "string"}},
}


def _as_proxy(record: dict[str, Any]) -> dict[str, Any]:
    record["sentinelsourcetype"] = "web-proxy"
    record["type"] = record["type"].replace(".sysmon.", ".web-proxy.")
    return record


def test_exemptions_apply_only_to_data_that_matches_the_contract(tmp_path: Path) -> None:
    sources = _contracts(tmp_path, sysmon={"type": "object"}, **{"web-proxy": _PROXY})
    borrowed = _as_proxy(copy.deepcopy(RAW))  # sysmon data claiming to be a proxy's: no `url`
    borrowed["data"]["verdict"] = "made-up"
    borrowed["data"]["winlog"]["event_data"]["Message"] = "action=block verdict=made-up"
    conforming = _as_proxy(copy.deepcopy(RAW))
    conforming["data"] = {"url": "https://www.example/", "verdict": "allowed"}
    event = copy.deepcopy(EVENT)
    event["metadata"]["log_provider"] = "web-proxy"
    inner = json.loads(event["raw_data"])
    inner["verdict"] = "made-up"
    event["raw_data"] = json.dumps(inner)
    _, _, clean = _run(tmp_path, [borrowed, conforming, event], "--source-schemas", str(sources))
    assert len(clean) == 3
    assert "verdict" not in clean[0]["data"]
    assert clean[0]["data"]["winlog"]["event_data"]["Message"] == pd.REDACTED
    assert clean[1]["data"] == {"url": "https://www.example/", "verdict": "allowed"}
    assert "verdict" not in json.loads(clean[2]["raw_data"])


# --- review 5 N6: a run that skipped files, or read nothing, does not pass ----------------------
def test_a_dataset_of_only_symlinks_fails(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside" / "a.ndjson", [RAW])
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "link.ndjson").symlink_to(outside)
    argv = [str(tmp_path / "in"), "--report-dir", str(tmp_path / "reports")]
    assert pd.main(argv, now=NOW) == 1
    assert "| Records read | 0 |" in _report_of(tmp_path)


def test_a_dataset_with_no_records_fails(tmp_path: Path) -> None:
    empty = tmp_path / "in" / "empty.ndjson"
    empty.parent.mkdir()
    empty.write_text("\n", encoding="utf-8")
    assert pd.main([str(empty), "--report-dir", str(tmp_path / "reports")], now=NOW) == 1


def test_clean_data_is_validated_against_its_contract_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real = pd.Checker.source

    class Counting:
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        def is_valid(self, instance: Any) -> bool:
            calls.append("is_valid")
            return bool(self.inner.is_valid(instance))

        def iter_errors(self, instance: Any) -> Any:
            calls.append("iter_errors")
            return self.inner.iter_errors(instance)

    def counting(self: Any, name: str) -> Any:
        validator = real(self, name)
        return None if validator is None else Counting(validator)

    monkeypatch.setattr(pd.Checker, "source", counting)
    labelled = copy.deepcopy(RAW)
    labelled["data"]["scenario_id"] = "x"
    code, _, clean = _run(tmp_path, [RAW, labelled])
    assert (code, len(clean)) == (0, 2)
    # Clean: one check. Redacted: its data changed, so it is checked again after redaction.
    assert calls == ["is_valid", "is_valid", "iter_errors"]
