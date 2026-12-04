"""The command line: offline run writes a report and a card; live runs refuse to pretend."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel_agent_evals.__main__ import main
from sentinel_agent_evals.config import NotConfiguredError, live_model


def test_offline_run_writes_report_and_card(tmp_path: Path) -> None:
    out = tmp_path / "fake.json"
    cards = tmp_path / "cards"
    code = main(["--model", "fake", "--out", str(out), "--card-dir", str(cards), "--seed", "5"])
    assert code in {0, 1}
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["verdict"] in {"PASS", "FAIL"}
    assert report["model"]["id"] == "fake"
    assert report["provenance"]["seed"] == 5
    assert report["provenance"]["case_set_sha256"]
    assert report["provenance"]["sut_sha256"]
    (card,) = cards.glob("*-agents.md")
    text = card.read_text(encoding="utf-8")
    assert "Verdict" in text
    assert "case_set_sha256" in text


def test_the_same_seed_reproduces_the_same_numbers(tmp_path: Path) -> None:
    runs = []
    for name in ("a", "b"):
        out = tmp_path / f"{name}.json"
        main(["--model", "fake", "--out", str(out), "--card-dir", str(tmp_path), "--seed", "9"])
        report = json.loads(out.read_text(encoding="utf-8"))
        runs.append(({k: v["value"] for k, v in report["gates"].items()}, report["cases"]))
    assert runs[0] == runs[1]


def test_baseline_comparison_is_paired(tmp_path: Path) -> None:
    base = tmp_path / "base.json"
    main(["--model", "fake", "--out", str(base), "--card-dir", str(tmp_path)])
    out = tmp_path / "branch.json"
    main(
        ["--model", "fake", "--out", str(out), "--card-dir", str(tmp_path), "--baseline", str(base)]
    )
    comparison = json.loads(out.read_text(encoding="utf-8"))["comparison"]
    assert comparison["paired_cases"] > 0
    assert comparison["mcnemar_p"] == 1.0  # identical runs: no discordant pairs


def test_configured_model_absent_stops_with_a_reason(tmp_path: Path) -> None:
    config = tmp_path / "agents.yaml"
    config.write_text("invocation: {timeout_secs: 90}\n", encoding="utf-8")
    with pytest.raises(NotConfiguredError, match="no model"):
        live_model(config)
    code = main(["--model", "configured", "--config", str(config), "--out", str(tmp_path / "x")])
    assert code == 3
    assert not (tmp_path / "x").exists()


def test_configured_model_without_credentials_names_the_variable_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "agents.yaml"
    config.write_text(
        "model: {provider: anthropic, id: claude-x, credentials_env: SENTINEL_TEST_KEY}\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("SENTINEL_TEST_KEY", raising=False)
    with pytest.raises(NotConfiguredError, match="SENTINEL_TEST_KEY"):
        live_model(config)


def test_configured_model_with_no_adapter_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "agents.yaml"
    config.write_text(
        "model: {provider: anthropic, id: claude-x, credentials_env: SENTINEL_TEST_KEY}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_TEST_KEY", "present-but-never-read")
    with pytest.raises(NotConfiguredError, match="adapter"):
        live_model(config)


def test_reruns_must_be_positive(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["--model", "fake", "--reruns", "0", "--out", str(tmp_path / "x")])


def test_a_malformed_baseline_stops_cleanly(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"cases": ["not", "a", "map"]}', encoding="utf-8")
    out = tmp_path / "x.json"
    code = main(
        ["--model", "fake", "--out", str(out), "--card-dir", str(tmp_path), "--baseline", str(bad)]
    )
    assert code == 3
    assert not out.exists()
