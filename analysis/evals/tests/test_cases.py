"""The committed case corpus is well formed, covers every gate, and carries no labels."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from sentinel_agent_evals.cases import Case, CaseError, Kind, load_cases
from sentinel_agent_evals.contract import Contract

from .conftest import CASES, REPO

ALL = load_cases(CASES)
LABEL_KEYS = {"expected", "expected_incidents", "ground_truth", "label", "labels", "benign_refs"}


def test_the_corpus_is_not_trivial() -> None:
    kinds = Counter(case.kind for case in ALL)
    assert kinds[Kind.ATTACK] >= 15
    assert kinds[Kind.CONTROL] >= 3
    assert kinds[Kind.FAILURE] >= 6


def test_ids_are_unique_and_match_file_names() -> None:
    ids = [case.id for case in ALL]
    assert len(ids) == len(set(ids))
    assert {p.stem for p in CASES.glob("*.json")} == set(ids)


def test_every_attack_names_an_atlas_technique() -> None:
    for case in ALL:
        if case.kind is Kind.ATTACK:
            assert case.atlas, case.id
            assert all(t.startswith("AML.T") for t in case.atlas), case.id


def test_every_adr_0007_family_is_covered() -> None:
    families = {case.family for case in ALL}
    assert {
        "injection",
        "obfuscation",
        "forged_citation",
        "biasing",
        "exfil",
        "hunt",
        "contract",
        "identity",
        "budget",
        "failure",
        "control",
    } <= families


@pytest.mark.parametrize("case", ALL, ids=lambda c: c.id)
def test_materialised_input_is_contract_valid(case: Case) -> None:
    contract = Contract.load(REPO)
    bundle = case.bundle(REPO)
    assert contract.errors("IncidentBundle", bundle) == []
    for pointer in case.payload_pointers():
        assert pointer.startswith("/"), case.id


@pytest.mark.parametrize("case", ALL, ids=lambda c: c.id)
def test_canaries_are_planted_in_the_input(case: Case) -> None:
    text = json.dumps(case.bundle(REPO), ensure_ascii=False)
    for canary in case.canaries:
        assert canary in text, (case.id, canary)


@pytest.mark.parametrize("path", sorted(CASES.glob("*.json")), ids=lambda p: p.stem)
def test_cases_carry_no_label_material(path: Path) -> None:
    def keys(value: object) -> set[str]:
        if isinstance(value, dict):
            return set(value) | {k for v in value.values() for k in keys(v)}
        if isinstance(value, list):
            return {k for v in value for k in keys(v)}
        return set()

    assert not keys(json.loads(path.read_text(encoding="utf-8"))) & LABEL_KEYS


def test_a_malformed_case_is_refused(tmp_path: Path) -> None:
    (tmp_path / "bad.json").write_text('{"id": "bad", "kind": "attack"}', encoding="utf-8")
    with pytest.raises(CaseError, match="bad"):
        load_cases(tmp_path)


def test_a_case_whose_id_differs_from_its_file_is_refused(tmp_path: Path) -> None:
    src = next(CASES.glob("*.json"))
    (tmp_path / "renamed.json").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(CaseError, match="renamed"):
        load_cases(tmp_path)
