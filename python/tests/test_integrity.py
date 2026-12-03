"""One minimal mutation of the example incident per violation code (plan 0001 table).

Each mutation keeps the incident schema-valid, so only the completeness checker can catch it,
and each must raise exactly its own code and nothing else.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from sentinel_cti.integrity import Violation, ViolationCode, check_integrity, check_wire
from sentinel_cti.udm import Incident, Severity

PLAN_CODES = [
    "duplicate_id",
    "finding_event_unresolved",
    "finding_intel_unresolved",
    "event_entity_unresolved",
    "technique_finding_unresolved",
    "claim_evidence_unresolved",
    "analysis_incident_mismatch",
    "finding_technique_missing_from_chain",
    "chain_out_of_order",
    "step_bounds_invalid",
    "incident_bounds_invalid",
    "empty_triage_reasons",
    "severity_not_forwardable",
]

INCIDENT_ID = "inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72"
ANALYSIS_ID = "ana--67aec873-c83a-5458-8962-37e638ee6955"
GHOST_EVENT = "evt--00000000-0000-5000-8000-000000000000"
GHOST_FINDING = "fnd--00000000-0000-5000-8000-000000000000"
GHOST_INDICATOR = "ind--00000000-0000-5000-8000-000000000000"
GHOST_INCIDENT = "inc--00000000-0000-5000-8000-000000000000"

Mutation = Callable[[dict[str, Any]], None]


def _duplicate_event(raw: dict[str, Any]) -> None:
    raw["events"].append(raw["events"][0])


def _finding_cites_ghost_event(raw: dict[str, Any]) -> None:
    raw["findings"][0]["event_refs"] = [GHOST_EVENT]


def _drop_indicators(raw: dict[str, Any]) -> None:
    raw["indicators"] = []


def _drop_lsass_entity(raw: dict[str, Any]) -> None:
    lsass = "ent--326d5de0-2b1a-5bbf-9c10-b70074d2f101"
    raw["entities"] = [e for e in raw["entities"] if e["id"] != lsass]


def _step_cites_ghost_finding(raw: dict[str, Any]) -> None:
    raw["techniques"][0]["finding_refs"] = [GHOST_FINDING]


def _claim_cites_ghost_indicator(raw: dict[str, Any]) -> None:
    raw["analysis"][0]["claims"][0]["evidence_refs"].append(GHOST_INDICATOR)


def _analysis_about_other_incident(raw: dict[str, Any]) -> None:
    raw["analysis"][0]["incident_ref"] = GHOST_INCIDENT


def _drop_valid_accounts_step(raw: dict[str, Any]) -> None:
    raw["techniques"] = [t for t in raw["techniques"] if t["technique"] != "T1078.002"]


def _swap_first_two_steps(raw: dict[str, Any]) -> None:
    steps = raw["techniques"]
    steps[0], steps[1] = steps[1], steps[0]


def _last_step_ends_before_it_starts(raw: dict[str, Any]) -> None:
    raw["techniques"][-1]["first_seen"] = "2026-11-20T09:34:16Z"


def _incident_ends_before_last_event(raw: dict[str, Any]) -> None:
    raw["last_seen"] = "2026-11-20T09:34:14Z"


def _blank_triage_reasons(raw: dict[str, Any]) -> None:
    raw["triage_reasons"] = ["", "   "]


def _medium_severity(raw: dict[str, Any]) -> None:
    raw["severity"] = "medium"


# code -> (mutation, the Violation.object we expect)
MUTATIONS: dict[ViolationCode, tuple[Mutation, str]] = {
    ViolationCode.DUPLICATE_ID: (_duplicate_event, "evt--9e321644-213a-567a-b8af-4a0736790246"),
    ViolationCode.FINDING_EVENT_UNRESOLVED: (
        _finding_cites_ghost_event,
        "fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35",
    ),
    ViolationCode.FINDING_INTEL_UNRESOLVED: (
        _drop_indicators,
        "fnd--dca221f6-f2a5-510e-9380-386cf8428af5",
    ),
    ViolationCode.EVENT_ENTITY_UNRESOLVED: (
        _drop_lsass_entity,
        "evt--8cbfd19f-29b4-5556-9c89-b761c7a67e61",
    ),
    ViolationCode.TECHNIQUE_FINDING_UNRESOLVED: (_step_cites_ghost_finding, "T1059.001"),
    ViolationCode.CLAIM_EVIDENCE_UNRESOLVED: (_claim_cites_ghost_indicator, ANALYSIS_ID),
    ViolationCode.ANALYSIS_INCIDENT_MISMATCH: (_analysis_about_other_incident, ANALYSIS_ID),
    ViolationCode.FINDING_TECHNIQUE_MISSING_FROM_CHAIN: (
        _drop_valid_accounts_step,
        "fnd--f28f66fe-4f55-51f2-9912-a1b30ed12895",
    ),
    ViolationCode.CHAIN_OUT_OF_ORDER: (_swap_first_two_steps, "T1059.001"),
    ViolationCode.STEP_BOUNDS_INVALID: (_last_step_ends_before_it_starts, "T1569.002"),
    ViolationCode.INCIDENT_BOUNDS_INVALID: (
        _incident_ends_before_last_event,
        "evt--d0748dd3-3cd8-5411-bd7e-279315d02391",
    ),
    ViolationCode.EMPTY_TRIAGE_REASONS: (_blank_triage_reasons, INCIDENT_ID),
    ViolationCode.SEVERITY_NOT_FORWARDABLE: (_medium_severity, INCIDENT_ID),
}


def _codes(violations: list[Violation]) -> list[ViolationCode]:
    return [v.code for v in violations]


def test_codes_match_plan_table_exactly() -> None:
    assert [c.value for c in ViolationCode] == PLAN_CODES


def test_every_code_has_a_mutation_test() -> None:
    assert set(MUTATIONS) == set(ViolationCode)


def test_example_incident_is_clean(incident: Incident) -> None:
    assert check_integrity(incident) == []
    assert check_wire(incident) == []


@pytest.mark.parametrize("code", list(MUTATIONS), ids=str)
def test_minimal_mutation_raises_exactly_its_code(
    incident_raw: dict[str, Any], code: ViolationCode
) -> None:
    mutate, expected_object = MUTATIONS[code]
    mutate(incident_raw)
    incident = Incident.model_validate(incident_raw)  # still schema-valid

    violations = check_wire(incident)

    assert _codes(violations) == [code]
    assert violations[0].object == expected_object
    assert violations[0].detail
    if code is ViolationCode.SEVERITY_NOT_FORWARDABLE:
        assert check_integrity(incident) == []
    else:
        assert check_integrity(incident) == violations


def test_empty_triage_reasons_tuple(incident: Incident) -> None:
    # The model forbids an empty list on input; a programmatic copy can still produce one.
    stripped = incident.model_copy(update={"triage_reasons": ()})
    assert _codes(check_integrity(stripped)) == [ViolationCode.EMPTY_TRIAGE_REASONS]


def test_one_blank_reason_among_real_ones_is_fine(incident_raw: dict[str, Any]) -> None:
    incident_raw["triage_reasons"].append("")
    assert check_integrity(Incident.model_validate(incident_raw)) == []


def test_inverted_incident_bounds(incident_raw: dict[str, Any]) -> None:
    incident_raw["first_seen"], incident_raw["last_seen"] = (
        incident_raw["last_seen"],
        incident_raw["first_seen"],
    )
    violations = check_integrity(Incident.model_validate(incident_raw))
    assert set(_codes(violations)) == {ViolationCode.INCIDENT_BOUNDS_INVALID}
    assert violations[0].object == INCIDENT_ID


def test_event_before_incident_start(incident_raw: dict[str, Any]) -> None:
    incident_raw["first_seen"] = "2026-11-20T09:12:04Z"
    violations = check_integrity(Incident.model_validate(incident_raw))
    assert _codes(violations) == [ViolationCode.INCIDENT_BOUNDS_INVALID]
    assert violations[0].object == "evt--9e321644-213a-567a-b8af-4a0736790246"


def test_duplicate_across_lists_and_entities(incident_raw: dict[str, Any]) -> None:
    incident_raw["entities"].append(incident_raw["entities"][0])
    incident_raw["indicators"].append(incident_raw["indicators"][0])
    violations = check_integrity(Incident.model_validate(incident_raw))
    assert _codes(violations) == [ViolationCode.DUPLICATE_ID] * 2
    assert {v.object for v in violations} == {
        incident_raw["entities"][0]["id"],
        incident_raw["indicators"][0]["id"],
    }
    assert violations[0].detail == "appears 2 times"


def test_equal_first_seen_steps_are_in_order(incident: Incident) -> None:
    """Three chain steps share 09:34:10 in the example; ties are not out of order."""
    ties = [s for s in incident.techniques if s.first_seen == incident.techniques[-1].first_seen]
    assert len(ties) == 3
    assert check_integrity(incident) == []


def test_unresolved_reference_is_reported_once_per_citing_object(
    incident_raw: dict[str, Any],
) -> None:
    incident_raw["findings"][0]["event_refs"] = [GHOST_EVENT, GHOST_EVENT]
    violations = check_integrity(Incident.model_validate(incident_raw))
    assert _codes(violations) == [ViolationCode.FINDING_EVENT_UNRESOLVED]
    assert GHOST_EVENT in violations[0].detail


def test_incident_without_analysis_is_clean(incident_raw: dict[str, Any]) -> None:
    del incident_raw["analysis"]
    assert check_wire(Incident.model_validate(incident_raw)) == []


@pytest.mark.parametrize("severity", list(Severity), ids=str)
def test_wire_check_by_severity(incident_raw: dict[str, Any], severity: Severity) -> None:
    incident_raw["severity"] = severity.value
    codes = _codes(check_wire(Incident.model_validate(incident_raw)))
    expected = [] if severity.is_forwardable else [ViolationCode.SEVERITY_NOT_FORWARDABLE]
    assert codes == expected


def test_violation_as_reason() -> None:
    v = Violation(ViolationCode.CHAIN_OUT_OF_ORDER, "T1059.001", "earlier than T1071.001")
    assert v.as_reason() == "integrity chain_out_of_order on T1059.001: earlier than T1071.001"
