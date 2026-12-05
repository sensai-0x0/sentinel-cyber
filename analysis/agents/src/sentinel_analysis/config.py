"""The schema of ``analysis/config/agents.yaml``: frozen, validated models (fail fast).

This module only validates an already-parsed tree (:func:`parse_config`); reading the file is the
service's job (``sentinel_analysis_service.loading``), so this package does no I/O.

The guardrail block is not a switch: every guardrail is enforced in code regardless. It is
validated here so the file cannot claim a weaker policy than the code applies.
"""

from __future__ import annotations

from typing import Annotated, Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sentinel_udm.primitives import SAFE_TOKEN_PATTERN

SEVERITY_IDS: Final = {"low": 2, "medium": 3, "high": 4, "critical": 5}

Proposal = Literal["severity", "techniques", "hunt_queries"]
SafeName = Annotated[str, Field(pattern=SAFE_TOKEN_PATTERN, max_length=64)]


class ConfigError(ValueError):
    """The configuration is invalid; the message names the file and the field, never secrets."""


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RunWhen(_Frozen):
    """One trigger. Exactly one field is set."""

    severity_at_least: Literal["low", "medium", "high", "critical"] | None = None
    distinct_tactics_at_least: Annotated[int, Field(ge=1)] | None = None
    findings_at_least: Annotated[int, Field(ge=1)] | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if sum(v is not None for v in self.model_dump().values()) != 1:
            raise ValueError("each run_when entry sets exactly one condition")
        return self


class Invocation(_Frozen):
    run_when: Annotated[tuple[RunWhen, ...], Field(min_length=1)]
    timeout_secs: Annotated[float, Field(gt=0, le=600)]
    analyst_timeout_secs: Annotated[float, Field(gt=0, le=600)]
    on_failure: Literal["proceed_without_note"]
    max_events_in_context: Annotated[int, Field(ge=1, le=10_000)]


class ModelConfig(_Frozen):
    provider: Literal["anthropic"]
    id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")]
    credentials_env: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
    max_tokens: Annotated[int, Field(ge=256, le=64_000)] = 8000
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    fallbacks: tuple[
        Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")], ...
    ] = ()
    """Models the provider may fall back to when the configured one declines (pinned, reviewed;
    a note credits the model that answered, and an answer from any other model is refused)."""


class Budgets(_Frozen):
    max_input_tokens_per_incident: Annotated[int, Field(ge=1)]
    max_output_tokens_per_incident: Annotated[int, Field(ge=1)]


class AnalystConfig(_Frozen):
    version: SafeName
    purpose: Annotated[str, Field(min_length=1, max_length=500)]
    may_propose: tuple[Proposal, ...] = ()


class Guardrails(_Frozen):
    require_citations: Literal[True]
    reject_unresolved_citations: Literal[True]
    severity: Literal["raise_only"]
    membership: Literal["append_never_remove"]
    hunts: Literal["propose_only"]
    event_content: Literal["data_block_only"]


class AgentsConfig(_Frozen):
    invocation: Invocation
    model: ModelConfig
    budgets: Budgets
    analysts: Annotated[dict[SafeName, AnalystConfig], Field(min_length=1)]
    guardrails: Guardrails

    @model_validator(mode="after")
    def _analyst_deadline_fits(self) -> Self:
        if self.invocation.analyst_timeout_secs > self.invocation.timeout_secs:
            raise ValueError("analyst_timeout_secs exceeds the incident's timeout_secs")
        return self


def parse_config(raw: Any, *, source: str = "agents.yaml") -> AgentsConfig:  # noqa: ANN401
    """Validate a parsed configuration tree. Errors name field paths, never values."""
    try:
        return AgentsConfig.model_validate(raw)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise ConfigError(f"{source}: invalid at {', '.join(fields)}") from None
