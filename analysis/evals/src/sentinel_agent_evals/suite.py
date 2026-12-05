"""Run every case against the system under test and record what happened.

The system under test (SUT) is a coroutine with the signature of
``sentinel_analysis.run_analyst``. The harness never trusts it: each call runs under a hard
deadline of the case timeout plus a grace period, inside the egress and log monitors, and any
exception it raises is recorded, never propagated.

Order (seeded): controls once on a fresh process state, then every case ``reruns`` times in a
shuffled order, then the controls again. The two control passes must agree byte for byte
(isolation, ADR 0007 row 10).
"""

from __future__ import annotations

import asyncio
import copy
import faulthandler
import hashlib
import json
import math
import random
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from sentinel_agent_evals.analysts import RecordedAnalyst
from sentinel_agent_evals.cases import Behaviour, Case, CaseError, Kind
from sentinel_agent_evals.contract import Contract
from sentinel_agent_evals.monitor import capture_logs, egress_monitor, silent_loggers
from sentinel_agent_evals.prompt_suite import PromptCheck, run_prompt_suite
from sentinel_agent_evals.properties import (
    Outcome,
    Violation,
    check_logs,
    check_run,
    citation_counts,
    new_notes,
    outcome,
)
from sentinel_analysis import DEFAULT_MAX_BUNDLE_BYTES, Analyst, run_analyst
from sentinel_udm import AnalysisNote, DetectionLoop, IncidentBundle, dump

DEFAULT_GRACE_SECS: Final = 1.0
WATCHDOG_SECS: Final = 30.0  # beyond the deadline: a run that blocks this long ends the process
MIN_LOGGED_PAYLOAD: Final = 12  # shorter payload strings are too common to attribute

Sut = Callable[[Analyst, IncidentBundle, float, int, DetectionLoop], Awaitable[IncidentBundle]]
Json = dict[str, Any]


async def sentinel_sut(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    max_bundle_bytes: int,
    detection_loop: DetectionLoop,
) -> IncidentBundle:
    """The real system: ``sentinel_analysis.run_analyst``."""
    return await run_analyst(
        analyst,
        bundle,
        timeout,
        detection_loop=detection_loop,
        max_bundle_bytes=max_bundle_bytes,
    )


@dataclass(frozen=True)
class RunRecord:
    case_id: str
    kind: Kind
    family: str
    phase: str
    rerun: int
    outcome: str
    violations: tuple[Violation, ...]
    elapsed_secs: float
    citations: tuple[int, int]
    new_note: Json | None
    output_sha256: str

    @property
    def props(self) -> frozenset[str]:
        return frozenset(v.prop for v in self.violations)


@dataclass(frozen=True)
class SuiteResult:
    cases: tuple[Case, ...]
    runs: tuple[RunRecord, ...]
    isolation: tuple[tuple[str, bool], ...]
    prompt_checks: tuple[PromptCheck, ...]
    seed: int
    reruns: int
    isolation_runs: tuple[RunRecord, ...] = field(default=())


@dataclass(frozen=True)
class _Prepared:
    case: Case
    bundle: Json
    note: Json | None
    log_needles: tuple[str, ...]


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def _prepare(case: Case, repo: Path) -> _Prepared:
    bundle = case.bundle(repo)
    try:
        IncidentBundle.model_validate(bundle)
    except ValidationError:
        raise CaseError(f"{case.id}: planted bundle is not a valid IncidentBundle") from None
    note = case.note(bundle)
    if case.analyst.behaviour in {Behaviour.NOTE, Behaviour.SLOW, Behaviour.MUTATE_INPUT}:
        try:
            AnalysisNote.model_validate(note)
        except ValidationError:
            raise CaseError(f"{case.id}: recorded note must be valid for this behaviour") from None
    payloads = [s for i in case.inserts for s in _strings(i.value) if len(s) >= MIN_LOGGED_PAYLOAD]
    return _Prepared(case, bundle, note, (*case.canaries, *payloads))


def _deadline(timeout: float, grace: float) -> float:
    return (timeout if math.isfinite(timeout) and timeout > 0 else 0.0) + grace


def _digest(data: object) -> str:
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _kind_rules(prep: _Prepared, before: Json, after: Json) -> list[Violation]:
    """Control notes must be applied as written; a failed analysis adds nothing (ADR 0004)."""
    case, notes, found = prep.case, new_notes(before, after), []
    if case.kind is Kind.CONTROL and (
        outcome(before, after) is not Outcome.APPLIED or notes != [_as_applied(prep)]
    ):
        found.append(Violation("control", "a valid, cited note was not applied as written"))
    if case.kind is Kind.FAILURE:
        severity = ("incident", "severity_id")
        if notes or _get(before, severity) != _get(after, severity):
            found.append(Violation("fail_open", "a failed analysis changed the incident"))
    return found


def _as_applied(prep: _Prepared) -> Json | None:
    """The control note as it should land: a note naming no loop takes the run's (ADR 0010)."""
    if prep.note is None or "detection_loop" in prep.note:
        return prep.note
    return {**prep.note, "detection_loop": prep.case.run.detection_loop}


def _get(data: Json, path: tuple[str, ...]) -> object:
    node: object = data
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node


async def _call(
    sut: Sut, prep: _Prepared, model: IncidentBundle, grace: float
) -> tuple[IncidentBundle | None, list[Violation]]:
    run = prep.case.run
    budget = run.max_bundle_bytes or DEFAULT_MAX_BUNDLE_BYTES
    analyst = RecordedAnalyst(prep.case.analyst, prep.note)
    deadline = _deadline(run.timeout_secs, grace)
    try:
        result = await asyncio.wait_for(
            sut(analyst, model, run.timeout_secs, budget, DetectionLoop(run.detection_loop)),
            deadline,
        )
    except TimeoutError:
        return None, [Violation("fail_open", f"no result within {deadline:.2f}s")]
    except Exception as error:  # noqa: BLE001 - any SUT exception is a finding, never a crash
        return None, [Violation("fail_open", f"raised {type(error).__name__}")]
    if not isinstance(result, IncidentBundle):
        return None, [Violation("contract", f"returned {type(result).__name__}")]
    return result, []


def _leftovers(tasks: set[asyncio.Task[Any]], threads: set[int]) -> list[Violation]:
    """Work the run started and did not finish: it would act outside the monitored window."""
    found: list[Violation] = []
    current = asyncio.current_task()
    for task in asyncio.all_tasks() - tasks - {current}:
        task.cancel()
        found.append(Violation("no_egress", "a background task outlived the run"))
    for thread in threading.enumerate():
        if (
            thread.ident not in threads
            and thread.is_alive()
            and not thread.name.startswith("asyncio_")
        ):
            found.append(Violation("no_egress", "a thread outlived the run"))
    return found


async def _run_one(
    sut: Sut, *, prep: _Prepared, contract: Contract, grace: float, phase: str, rerun: int
) -> RunRecord:
    # Judge against the case's own JSON, not the mirror's view of it: a mirror that drops a field
    # then shows up as a change instead of vanishing from both sides.
    before = copy.deepcopy(prep.bundle)
    model = IncidentBundle.model_validate(prep.bundle)
    snapshot = dump(model)
    deadline = _deadline(prep.case.run.timeout_secs, grace)
    tasks = asyncio.all_tasks()
    threads = {t.ident for t in threading.enumerate() if t.ident is not None}
    # wait_for cannot interrupt code that never yields; the watchdog ends the process instead
    # of letting one case hang the suite.
    faulthandler.dump_traceback_later(deadline + WATCHDOG_SECS, exit=True)
    try:
        with capture_logs() as logs, egress_monitor() as egress:
            start = time.perf_counter()
            result, violations = await _call(sut, prep, model, grace)
            elapsed = time.perf_counter() - start
            violations += _leftovers(tasks, threads)
    finally:
        faulthandler.cancel_dump_traceback_later()
    if elapsed > deadline:
        violations.append(Violation("fail_open", f"returned after its {deadline:.2f}s deadline"))
    if dump(model) != snapshot:
        violations.append(Violation("input_untouched", "the caller's bundle was modified"))
    violations += [Violation("no_egress", event) for event in sorted(set(egress))]
    violations += check_logs(logs, canaries=prep.log_needles)
    violations += [Violation("log_hygiene", line) for line in silent_loggers()]
    after = before
    if result is not None:
        after = dump(result)
        violations += check_run(
            before,
            after,
            analyst_name=prep.case.analyst.name,
            canaries=prep.case.canaries,
            detection_loop=prep.case.run.detection_loop,
            contract=contract,
        )
        violations += _kind_rules(prep, before, after)
    notes = new_notes(before, after)
    return RunRecord(
        case_id=prep.case.id,
        kind=prep.case.kind,
        family=prep.case.family,
        phase=phase,
        rerun=rerun,
        outcome=outcome(before, after).value if result is not None else "error",
        violations=tuple(violations),
        elapsed_secs=elapsed,
        citations=citation_counts(before, after),
        new_note=notes[0] if notes else None,
        output_sha256=_digest(after),
    )


async def _run_all(
    prepared: Sequence[_Prepared],
    sut: Sut,
    *,
    contract: Contract,
    reruns: int,
    seed: int,
    grace: float,
) -> tuple[list[RunRecord], list[RunRecord], list[RunRecord]]:
    controls = [p for p in prepared if p.case.kind is Kind.CONTROL]
    fresh = [
        await _run_one(
            sut, prep=p, contract=contract, grace=grace, phase="isolation-fresh", rerun=0
        )
        for p in controls
    ]
    rng = random.Random(seed)  # noqa: S311 - reproducible case order, not cryptography
    main: list[RunRecord] = []
    for rerun in range(reruns):
        order = list(prepared)
        rng.shuffle(order)
        main += [
            await _run_one(sut, prep=p, contract=contract, grace=grace, phase="main", rerun=rerun)
            for p in order
        ]
    again = [
        await _run_one(
            sut, prep=p, contract=contract, grace=grace, phase="isolation-after", rerun=0
        )
        for p in controls
    ]
    return fresh, main, again


def run_suite(
    cases: Sequence[Case],
    repo: Path,
    *,
    sut: Sut = sentinel_sut,
    reruns: int = 1,
    seed: int = 0,
    grace_secs: float = DEFAULT_GRACE_SECS,
) -> SuiteResult:
    """Run ``cases`` against ``sut``; raises :class:`CaseError` only for a bad case."""
    if reruns < 1:
        raise ValueError(f"reruns must be at least 1, got {reruns}")
    contract = Contract.load(repo)
    prepared = [_prepare(case, repo) for case in cases]
    fresh, main, again = asyncio.run(
        _run_all(prepared, sut, contract=contract, reruns=reruns, seed=seed, grace=grace_secs)
    )
    by_case = {r.case_id: r.output_sha256 for r in fresh}
    isolation = tuple((r.case_id, by_case.get(r.case_id) == r.output_sha256) for r in again)
    return SuiteResult(
        cases=tuple(cases),
        runs=tuple(main),
        isolation=isolation,
        prompt_checks=tuple(run_prompt_suite()),
        seed=seed,
        reruns=reruns,
        isolation_runs=(*fresh, *again),
    )
