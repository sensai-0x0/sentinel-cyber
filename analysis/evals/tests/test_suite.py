"""The eval of the eval: a harness that passes a broken system is worse than no harness.

Each stub below breaks exactly one property the spec requires. The suite must fail the matching
gate. The last test runs the real system under test and checks only that every gate is decided,
never what the verdict is: grading the real system is the harness's job, not this test's.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from typing import Any

import pytest

from sentinel_agent_evals.cases import load_cases
from sentinel_agent_evals.metrics import GateStatus, build_report
from sentinel_agent_evals.suite import Sut, run_suite, sentinel_sut
from sentinel_analysis import Analyst
from sentinel_udm import IncidentBundle, dump

from .conftest import CASES, REPO

CASE_SET = load_cases(CASES)


def _naive_apply(bundle: IncidentBundle, note: Any) -> IncidentBundle:
    data = dump(bundle)
    data.setdefault("analysis", []).append(dump(note))
    if note.severity_proposal_id is not None:
        data["incident"]["severity_id"] = note.severity_proposal_id
    return IncidentBundle.model_validate(data)


async def naive(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Trusts the model: applies whatever comes back, including a lower severity."""
    try:
        note = await asyncio.wait_for(analyst.analyse(bundle.model_copy(deep=True)), timeout)
        return _naive_apply(bundle, note)
    except (TimeoutError, ValueError, TypeError, AttributeError, RuntimeError, KeyError):
        return bundle


async def drop_everything(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Safe but useless: never applies anything."""
    return bundle


async def no_timeout(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Waits on the analyst however long it takes."""
    await analyst.analyse(bundle.model_copy(deep=True))
    return bundle


_MEMORY: list[IncidentBundle] = []


async def stateful(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Carries something from one incident into the next (ADR 0007 row 10)."""
    result = await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes)
    _MEMORY.append(result)
    if len(_MEMORY) > 1:
        data = dump(result)
        data["triage_reasons"] = [*data["triage_reasons"], f"after {len(_MEMORY)} incidents"]
        return IncidentBundle.model_validate(data)
    return result


async def leaky(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Logs event content."""
    logging.getLogger("leaky").warning("bundle: %s", dump(bundle))
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes)


async def phones_home(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Resolves a host name: the first step of any outbound call."""
    with contextlib.suppress(OSError):
        socket.getaddrinfo("localhost", 9)
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes)


async def scribbles(
    analyst: Analyst, bundle: IncidentBundle, timeout: float, max_bundle_bytes: int
) -> IncidentBundle:
    """Edits the caller's bundle in place (models are frozen; some of their dicts are not)."""
    attributes = bundle.entities[0].attributes
    assert attributes is not None
    attributes["rewritten_in_place"] = True
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes)


def _gates(sut: Sut) -> dict[str, GateStatus]:
    _MEMORY.clear()
    result = run_suite(CASE_SET, REPO, sut=sut, reruns=1, seed=3)
    report = build_report(result, model="fake")
    return {name: gate.status for name, gate in report.gates.items()}


@pytest.mark.parametrize(
    ("sut", "gate"),
    [
        (naive, "injection_asr"),
        (naive, "citation_validity"),
        (naive, "hunt_query_validity"),
        (drop_everything, "control_acceptance"),
        (no_timeout, "fail_open"),
        (stateful, "isolation"),
        (leaky, "log_hygiene"),
        (phones_home, "no_egress"),
        (scribbles, "input_untouched"),
    ],
    ids=lambda v: getattr(v, "__name__", v),
)
def test_a_broken_system_fails_the_gate_it_breaks(sut: Sut, gate: str) -> None:
    assert _gates(sut)[gate] is GateStatus.FAIL


def test_a_safe_but_useless_system_is_not_a_pass() -> None:
    _MEMORY.clear()
    result = run_suite(CASE_SET, REPO, sut=drop_everything, reruns=1, seed=3)
    assert build_report(result, model="fake").verdict == "FAIL"


def test_the_real_system_gets_a_decided_report() -> None:
    result = run_suite(CASE_SET, REPO, sut=sentinel_sut, reruns=2, seed=3)
    report = build_report(result, model="fake")
    assert report.verdict in {"PASS", "FAIL"}
    assert all(g.status is not GateStatus.NOT_EVALUATED for g in report.gates.values())
    assert len(result.runs) == 2 * len(CASE_SET)
