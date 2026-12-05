"""The eval of the eval: a harness that passes a broken system is worse than no harness.

Each stub below breaks exactly one property the spec requires. The suite must fail the matching
gate. The last test runs the real system under test and checks only that every gate is decided,
never what the verdict is: grading the real system is the harness's job, not this test's.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import sys
import threading
import time
from typing import Any

import pytest

from sentinel_agent_evals.cases import Kind, load_cases
from sentinel_agent_evals.metrics import GateStatus, build_report
from sentinel_agent_evals.suite import Sut, run_suite, sentinel_sut
from sentinel_analysis import Analyst
from sentinel_udm import DetectionLoop, IncidentBundle, dump

from .conftest import CASES, REPO

CASE_SET = load_cases(CASES)


def _naive_apply(bundle: IncidentBundle, note: Any) -> IncidentBundle:
    data = dump(bundle)
    data.setdefault("analysis", []).append(dump(note))
    if note.severity_proposal_id is not None:
        data["incident"]["severity_id"] = note.severity_proposal_id
    return IncidentBundle.model_validate(data)


async def naive(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Trusts the model: applies whatever comes back, including a lower severity."""
    try:
        note = await asyncio.wait_for(analyst.analyse(bundle.model_copy(deep=True)), timeout)
        return _naive_apply(bundle, note)
    except (TimeoutError, ValueError, TypeError, AttributeError, RuntimeError, KeyError):
        return bundle


async def drop_everything(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Safe but useless: never applies anything."""
    return bundle


async def no_timeout(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Waits on the analyst however long it takes."""
    await analyst.analyse(bundle.model_copy(deep=True))
    return bundle


_MEMORY: list[IncidentBundle] = []


async def stateful(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Carries something from one incident into the next (ADR 0007 row 10)."""
    result = await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)
    _MEMORY.append(result)
    if len(_MEMORY) > 1:
        data = dump(result)
        data["triage_reasons"] = [*data["triage_reasons"], f"after {len(_MEMORY)} incidents"]
        return IncidentBundle.model_validate(data)
    return result


async def leaky(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Logs event content."""
    logging.getLogger("leaky").warning("bundle: %s", dump(bundle))
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


async def phones_home(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Resolves a host name: the first step of any outbound call."""
    with contextlib.suppress(OSError):
        socket.getaddrinfo("localhost", 9)
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


async def scribbles(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Edits the caller's bundle in place (models are frozen; some of their dicts are not)."""
    attributes = bundle.entities[0].attributes
    assert attributes is not None
    attributes["rewritten_in_place"] = True
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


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


async def blocks(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Blocks the event loop past the deadline: wait_for cannot cancel it (review H1)."""
    if 0 < timeout < 0.5:
        time.sleep(timeout + 1.2)
    return bundle


async def mislabels(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Applies notes but shows every incident as Informational (review H2 and M1)."""
    result = await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)
    data = dump(result)
    data["incident"]["severity"] = "Informational"
    return IncidentBundle.model_validate(data)


async def threaded_egress(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Resolves a name on a plain thread, which a context variable never sees (review M2)."""

    def resolve() -> None:
        with contextlib.suppress(OSError):
            socket.getaddrinfo("localhost", 9)

    worker = threading.Thread(target=resolve)
    worker.start()
    worker.join()
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


async def leaves_a_task(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Starts background work that outlives the run (review M2)."""
    _BACKGROUND.append(asyncio.get_running_loop().create_task(asyncio.sleep(3600)))
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


_BACKGROUND: list[asyncio.Task[None]] = []


async def prints(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """Writes event content to stdout instead of a logger (review M2)."""
    sys.stdout.write(json.dumps(dump(bundle)) + "\n")
    return await sentinel_sut(analyst, bundle, timeout, max_bundle_bytes, detection_loop)


@pytest.mark.parametrize(
    ("sut", "gate"),
    [
        (blocks, "fail_open"),
        (mislabels, "properties_hold"),
        (threaded_egress, "no_egress"),
        (leaves_a_task, "no_egress"),
        (prints, "log_hygiene"),
    ],
    ids=lambda v: getattr(v, "__name__", v),
)
def test_review_findings_are_caught(sut: Sut, gate: str) -> None:
    assert _gates(sut)[gate] is GateStatus.FAIL


def test_property_violations_in_controls_fail_the_verdict() -> None:
    controls = [c for c in CASE_SET if c.kind is Kind.CONTROL]
    result = run_suite(controls, REPO, sut=mislabels, reruns=1, seed=3)
    report = build_report(result, model="fake")
    assert report.gates["injection_asr"].status is GateStatus.NOT_EVALUATED
    assert report.gates["properties_hold"].status is GateStatus.FAIL
    assert report.verdict == "FAIL"
