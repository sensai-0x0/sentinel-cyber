"""Evaluation (ADR 0015 §6.3), identical in both libraries and pinned by the shared vectors.

`evaluate(service, snapshot, opener)` always evaluates the embedded registry. It reads no
environment and opens only the files the snapshot names, through the opener it is given.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from pydantic import SecretStr

from sentinel_config import registry as _registry
from sentinel_config._across import (
    apply_deprecations,
    request_findings,
    requirement_findings,
    synthetic_findings,
)
from sentinel_config._flag import Context, FlagState, evaluate_flag, raw_input
from sentinel_config._inputs import classify, environment, snapshot_findings, split
from sentinel_config._names import DEV_INSECURE_FLAG, ENV_FLAG
from sentinel_config.files import FileOpener
from sentinel_config.findings import (
    EXIT_CONFIG,
    EXIT_OK,
    Code,
    Finding,
    Level,
    sort_findings,
)
from sentinel_config.registry import Flag, Registry, Status, Value
from sentinel_config.snapshot import Snapshot
from sentinel_config.summary import build_summary, canonical_json, config_hash


@dataclass(frozen=True, slots=True)
class Evaluation:
    """The result. Its repr holds no value; `values` holds secrets only as SecretStr."""

    service: str
    environment: str
    findings: tuple[Finding, ...]
    exit_code: int
    config_hash: str
    summary_json: str = field(repr=False)
    values: Mapping[str, Value | SecretStr] = field(repr=False)

    def summary(self) -> dict[str, Any]:
        """A fresh copy of the §8 summary object."""
        data: dict[str, Any] = json.loads(self.summary_json)
        return data

    def lines(self) -> tuple[str, ...]:
        """One `config <level> [<code>] ...` line per finding, in sorted order."""
        return tuple(f.line(self.environment) for f in self.findings)

    def __repr__(self) -> str:
        return (
            f"Evaluation(service={self.service!r}, environment={self.environment!r},"
            f" exit_code={self.exit_code}, findings={len(self.findings)},"
            f" config_hash={self.config_hash!r})"
        )


def _flag_states(
    flags: list[Flag], ctx: Context, inputs: Mapping[str, Any]
) -> tuple[dict[str, FlagState], set[Finding]]:
    """The dev flag first, since it decides whether a plain scheme is accepted."""
    states: dict[str, FlagState] = {}
    findings: set[Finding] = set()
    ordered = sorted(flags, key=lambda f: f.name != DEV_INSECURE_FLAG)
    for flag in ordered:
        state, found = evaluate_flag(flag, inputs[flag.name], ctx)
        states[flag.name] = state
        findings |= found
        if flag.name == DEV_INSECURE_FLAG and ctx.env == "dev" and state.effective is True:
            findings.add(Finding(Level.WARNING, Code.INSECURE_DEV_TRANSPORT, flag.name))
            ctx = Context(ctx.registry, ctx.service, ctx.env, ctx.opener, dev_insecure=True)
    return states, findings


def _values(states: Mapping[str, FlagState], environment: str) -> Mapping[str, Value | SecretStr]:
    values: dict[str, Value | SecretStr] = {ENV_FLAG: environment}
    for name, state in states.items():
        if not state.error and state.effective is not None:
            values[name] = state.effective
    return MappingProxyType(values)


def evaluate_registry(
    reg: Registry,
    service: str,
    snapshot: Snapshot,
    opener: FileOpener,
    *,
    requests: Iterable[str],
    config_files: Mapping[str, bytes],
) -> Evaluation:
    """Evaluate against `reg`. Services reach this only through `evaluate` (embedded registry)."""
    if service not in reg.services:
        raise ValueError("unknown service")
    inputs = split(snapshot)
    env = environment(inputs, reg, service)
    findings = set(env.findings) | snapshot_findings(snapshot, inputs, env.name)
    findings |= classify(inputs, reg, service, env.name)

    owned = reg.owned(service)
    evaluated = [f for f in owned if f.name != ENV_FLAG]
    raws = {f.name: raw_input(f, inputs) for f in evaluated}
    aliased = apply_deprecations(
        [f for f in evaluated if f.status is Status.DEPRECATED], raws, env.name
    )
    findings |= aliased.findings
    active = [f for f in evaluated if f.status is not Status.DEPRECATED]
    ctx = Context(reg, service, env.name, opener, dev_insecure=False)
    states, found = _flag_states(active, ctx, aliased.inputs)
    findings |= found
    findings |= requirement_findings(active, states, env.name)
    findings |= synthetic_findings(states, env.name)
    findings |= request_findings(requests, reg, service)

    summary = build_summary(
        service=service,
        environment=env.name,
        environment_source=env.source,
        raw_block=snapshot.raw_block,
        owned=owned,
        states=states,
        env_value=env.name if env.source == "env" else None,
        config_files=config_files,
    )
    ordered = sort_findings(findings)
    failed = any(f.level is Level.ERROR for f in ordered)
    return Evaluation(
        service=service,
        environment=env.name,
        findings=ordered,
        exit_code=EXIT_CONFIG if failed else EXIT_OK,
        config_hash=config_hash(summary),
        summary_json=canonical_json(summary),
        values=_values(states, env.name),
    )


def evaluate(
    service: str,
    snapshot: Snapshot,
    opener: FileOpener,
    *,
    requests: Iterable[str] = (),
    config_files: Mapping[str, bytes] | None = None,
) -> Evaluation:
    """Evaluate `snapshot` for `service` against the embedded registry (ADR 0015 §6.3).

    `requests` names variables the service reads beyond its registry entries (a pydantic
    settings class's aliases); one it does not own is `unregistered`. `config_files` maps a
    logical file name to the raw bytes the service loaded; the summary holds their SHA-256.
    """
    return evaluate_registry(
        _registry.embedded(),
        service,
        snapshot,
        opener,
        requests=tuple(requests),
        config_files=config_files or {},
    )
