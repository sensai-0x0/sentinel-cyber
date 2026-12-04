"""The entry point emits deterministic, canonical RawRecords and paces them on request."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from emitter import config, envelope
from emitter.ids import log_id
from emitter.main import _deliveries, _ingest_lag, day_windows, generate_day, main
from emitter.world import build_world

CONFIG_DIR = Path(__file__).resolve().parent / "fixtures" / "tiny"
REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "schemas" / "udm" / "v2" / "udm.schema.json"
# Test-only seed. It labels nothing that is ever evaluated.
SEED = 0x5EED_0000_0000_0004


def _load(**overrides: Any) -> config.SimulatorConfig:
    return config.load(
        CONFIG_DIR,
        environ={config.SEED_ENV: str(SEED)},
        overrides=overrides or None,
    )


def _raw_record_validator() -> jsonschema.Draft202012Validator:
    root = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    schema = {
        "$schema": root["$schema"],
        "$id": root["$id"],
        "$defs": root["$defs"],
        "$ref": "#/$defs/RawRecord",
    }
    return jsonschema.Draft202012Validator(schema)


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, *args: str
) -> list[dict[str, Any]]:
    monkeypatch.setenv(config.SEED_ENV, str(SEED))
    output = tmp_path / name
    assert main(["--config-dir", str(CONFIG_DIR), "--output", str(output), *args]) == 0
    return [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]


def test_generate_day_is_deterministic_sorted_and_in_window() -> None:
    simulator = _load()
    world = build_world(simulator.organisation, simulator.generation.seed)
    start = simulator.generation.start.astimezone(UTC)
    end = start + timedelta(days=1)

    first = generate_day(simulator, world, start, end)
    assert first
    assert first == generate_day(simulator, world, start, end)
    assert first == sorted(first, key=lambda emission: emission.sort_key())
    assert all(start <= emission.time < end for emission in first)

    users = {value for emission in first for kind, value in emission.entities if kind == "user"}
    assert any(user.startswith("user_") for user in users)
    assert any(user.startswith("service_") for user in users)


def test_main_writes_canonical_raw_records_deterministically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = _run(tmp_path, monkeypatch, "first.ndjson", "--days", "1")
    second = _run(tmp_path, monkeypatch, "second.ndjson", "--days", "1")
    assert first == second
    assert len(first) > 100

    validator = _raw_record_validator()
    for event in first[:200] + first[-50:]:
        validator.validate(event)

    times = [event["time"] for event in first]
    assert times == sorted(times)
    assert len({event["id"] for event in first}) == len(first)
    for event in first:
        index, _, document = event["subject"].partition("/")
        assert document, "subject must be <index>/<document id>"
        assert event["id"] == log_id(index, document)
        assert event["sentinelsourcetype"] == event["type"].split(".")[-2]
        assert event["sentinelorigin"] == "synthetic"
        assert envelope.routing_key(event) == f"raw.{event['sentinelsourcetype']}"
        moment = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        assert moment < datetime(2026, 12, 2, tzinfo=UTC)


def test_a_day_slice_reproduces_the_full_run_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    full = _run(tmp_path, monkeypatch, "full.ndjson", "--days", "2")
    sliced = _run(tmp_path, monkeypatch, "slice.ndjson", "--start-day", "1", "--days", "1")
    second_day = "2026-12-02T00:00:00"
    assert {event["id"] for event in sliced} == {
        event["id"] for event in full if event["time"] >= second_day
    }
    assert {event["id"] for event in sliced}.isdisjoint(
        {event["id"] for event in full if event["time"] < second_day}
    )


def test_day_windows_stay_inside_the_run() -> None:
    simulator = _load()
    windows = list(day_windows(simulator, 0, simulator.generation.duration_days))
    assert [offset for offset, _, _ in windows] == [0, 1]
    assert windows[0][1] == simulator.generation.start.astimezone(UTC)
    assert windows[-1][2] == simulator.generation.start.astimezone(UTC) + timedelta(days=2)


def test_duplicate_rate_is_deterministic_and_bounded() -> None:
    always = _load(duplicate_rate=1.0)
    never = _load(duplicate_rate=0.0)
    assert {_deliveries(always, sequence) for sequence in range(100)} == {2}
    assert {_deliveries(never, sequence) for sequence in range(100)} == {1}


def test_ingest_lag_stays_inside_the_configured_range() -> None:
    simulator = _load()
    low, high = simulator.generation.ingest_lag_seconds
    lags = [_ingest_lag(simulator, sequence) for sequence in range(100)]
    assert lags == [_ingest_lag(simulator, sequence) for sequence in range(100)]
    assert all(timedelta(seconds=low) <= lag <= timedelta(seconds=high) for lag in lags)


def test_main_refuses_broker_and_output_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(config.SEED_ENV, str(SEED))
    with pytest.raises(SystemExit) as error:
        main(["--config-dir", str(CONFIG_DIR), "--broker", "--output", str(tmp_path / "x")])
    assert error.value.code == 2


def test_main_reports_a_missing_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(config.SEED_ENV, raising=False)
    assert main(["--config-dir", str(CONFIG_DIR), "--output", "-"]) == 2
