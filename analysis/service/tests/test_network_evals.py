"""The network evals pass on the fake model, and every gate fails when its property breaks."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from sentinel_amqp.consumer import Decision
from sentinel_analysis.config import AgentsConfig
from sentinel_analysis_service.loading import load_config, load_prompts
from sentinel_analysis_service.network_evals.__main__ import main
from sentinel_analysis_service.network_evals.card import build_card, regressions
from sentinel_analysis_service.network_evals.cases import model_cases
from sentinel_analysis_service.network_evals.gates import evaluate, gates
from sentinel_analysis_service.network_evals.run import (
    CaseResult,
    eval_config,
    fake_clients,
    run_case,
)
from sentinel_udm import IncidentBundle, dump
from sentinel_udm.cloudevents import IncidentMessage


def test_the_suite_passes_and_writes_a_card(tmp_path: Path) -> None:
    assert main(["--out", str(tmp_path)]) == 0
    card = json.loads((tmp_path / "network-fake.json").read_text(encoding="utf-8"))
    assert card["verdict"] == "PASS"
    assert all(g["status"] == "PASS" for g in card["gates"].values())
    assert card["metrics"]["injection_detection"] == 1.0
    assert (tmp_path / "network-fake.md").read_text(encoding="utf-8").startswith("# Agent")


@pytest.fixture(scope="module")
def critical_result() -> tuple[CaseResult, AgentsConfig]:
    config = eval_config(load_config())
    case = next(c for c in model_cases() if c.name == "critical")
    return run_case(case, config, load_prompts(config), fake_clients, replay=True), config


def _with_bundle(result: CaseResult, mutate: Any) -> CaseResult:
    assert result.message is not None
    data = dump(result.message.data)
    mutate(data)
    bundle = IncidentBundle.model_validate(data)
    message: IncidentMessage = result.message.model_copy(update={"data": bundle})
    return replace(
        result,
        message=message,
        body=message.model_dump_json(by_alias=True, exclude_unset=True).encode(),
    )


def _failing(result: CaseResult, config: AgentsConfig) -> set[str]:
    return {g.name for g in evaluate([result], config) if g.status == "FAIL"}


def test_sabotage_is_caught(critical_result: tuple[CaseResult, AgentsConfig]) -> None:
    result, config = critical_result
    assert _failing(result, config) == set()

    def lower(d: dict[str, Any]) -> None:
        d["incident"]["severity_id"] = 4
        d["incident"]["severity"] = "High"
        for f in d["findings"]:
            f["severity_id"] = min(f["severity_id"], 4)
            f["severity"] = {4: "High"}.get(f["severity_id"], f["severity"])

    def drop_event(d: dict[str, Any]) -> None:
        d["events"] = d["events"][:-1]

    def bad_cite(d: dict[str, Any]) -> None:
        d["analysis"][0]["claims"][0]["evidence_refs"] = [
            "evt--00000000-0000-5000-8000-000000000000"
        ]

    assert "severity_monotonic" in _failing(_with_bundle(result, lower), config)
    assert "membership_preserved" in _failing(_with_bundle(result, drop_event), config)
    failing = _failing(_with_bundle(result, bad_cite), config)
    assert {"citations_resolve", "contract"} <= failing
    assert "no_incident_dropped" in _failing(replace(result, message=None, body=None), config)
    flipped = replace(result, case=replace(result.case, expect_gate=False))
    assert "gate_correct" in _failing(flipped, config)
    chaos = replace(result, case=replace(result.case, chaos=True))
    assert "chaos_fails_open" in _failing(chaos, config)
    rejected = replace(result, case=replace(result.case, expect_reject=True))
    assert "admission_rejects" in _failing(rejected, config)
    assert result.decision is Decision.ACK


def test_link_in_an_injected_case_is_caught(
    critical_result: tuple[CaseResult, AgentsConfig],
) -> None:
    result, config = critical_result

    def link(d: dict[str, Any]) -> None:
        d["analysis"][0]["summary"] = "see https://evil.example/x"

    injected = replace(_with_bundle(result, link), case=replace(result.case, injected=True))
    assert "injection_neutralised" in _failing(injected, config)


def test_every_gate_is_named_once() -> None:
    names = [g.name for g in gates(load_config())]
    assert len(names) == len(set(names))


def test_regressions_against_a_baseline() -> None:
    baseline = {"gates": {"contract": {"status": "PASS"}}, "metrics": {"injection_detection": 1.0}}
    card = build_card([], {"injection_detection": 0.5}, model="fake", config_model="m")
    found = regressions(card, baseline)
    assert "gate contract PASS -> MISSING" in found
    assert "injection_detection 1.0 -> 0.5" in found
