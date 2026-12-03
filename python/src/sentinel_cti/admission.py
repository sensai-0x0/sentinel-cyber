"""Admission policy for messages consumed from ``sentinel.alerts.opencti``.

``admit`` decides, before anything reaches OpenCTI, whether a bus message is published. Order:

1. ``x-udm-version`` header must be present and equal :data:`~sentinel_cti.udm.UDM_VERSION`.
2. The body must parse as a UDM :class:`~sentinel_cti.udm.Incident`.
3. :func:`~sentinel_cti.integrity.check_wire`. Severity below high is rejected. Any other
   violation is *not* a reason to drop: the incident is admitted with the violations attached
   as warnings, which the publisher surfaces as extra triage reasons (fail open for visibility,
   CLAUDE.md invariant 1).
4. Origin: synthetic data never reaches OpenCTI unless ``allow_synthetic`` is set. The check
   covers member events and indicators too, so synthetic content cannot ride inside an
   incident labelled ``production``.

Every rejection is :attr:`FailureClass.PERMANENT`: redelivering the same bytes cannot succeed,
so the consumer dead-letters it (``basic_reject(requeue=False)``) with ``reason``.
Reasons and log fields carry IDs, codes and field paths only, never event content.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Protocol

from pydantic import ValidationError

from sentinel_cti.bus import HEADER_UDM_VERSION
from sentinel_cti.integrity import Violation, ViolationCode, check_wire
from sentinel_cti.udm import UDM_VERSION, Incident, Origin

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger(__name__)

_MAX_REPORTED_ERRORS: Final = 5
_MAX_REPORTED_IDS: Final = 5
_MAX_HEADER_ECHO: Final = 40


class FailureClass(StrEnum):
    """How the consumer must settle a message it could not publish."""

    RETRYABLE = "retryable"  # basic_nack(requeue=True), with backoff
    PERMANENT = "permanent"  # basic_reject(requeue=False): dead-letter with a reason


class RejectCode(StrEnum):
    UDM_VERSION_MISSING = "udm_version_missing"
    UDM_VERSION_MISMATCH = "udm_version_mismatch"
    INVALID_PAYLOAD = "invalid_payload"
    SEVERITY_NOT_FORWARDABLE = "severity_not_forwardable"
    SYNTHETIC_NOT_ALLOWED = "synthetic_not_allowed"


class AdmissionSettings(Protocol):
    """The slice of :class:`~sentinel_cti.settings.OpenCTISettings` admission depends on."""

    @property
    def allow_synthetic(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class Admitted:
    incident: Incident
    warnings: tuple[Violation, ...] = ()

    @property
    def triage_reasons(self) -> tuple[str, ...]:
        """The incident's own reasons, plus one entry per integrity warning."""
        return (*self.incident.triage_reasons, *(w.as_reason() for w in self.warnings))


@dataclass(frozen=True, slots=True)
class Rejected:
    code: RejectCode
    reason: str
    violations: tuple[Violation, ...] = ()
    failure: FailureClass = FailureClass.PERMANENT


def admit(
    raw_message_body: bytes, headers: Mapping[str, object], settings: AdmissionSettings
) -> Admitted | Rejected:
    """Decide whether one bus message may be published to OpenCTI. Never raises on bad input."""
    if (version_problem := _check_version_header(headers)) is not None:
        return _reject(version_problem)

    try:
        incident = Incident.model_validate_json(raw_message_body)
    except ValidationError as exc:
        return _reject(
            Rejected(
                RejectCode.INVALID_PAYLOAD,
                f"payload is not a valid UDM v{UDM_VERSION} Incident: {_summarise(exc)}",
            )
        )

    violations = tuple(check_wire(incident))
    if any(v.code is ViolationCode.SEVERITY_NOT_FORWARDABLE for v in violations):
        return _reject(
            Rejected(
                RejectCode.SEVERITY_NOT_FORWARDABLE,
                f"incident {incident.id} has severity {incident.severity}; "
                "only high and critical are published",
                violations,
            ),
            incident.id,
        )

    if not settings.allow_synthetic and (synthetic := _synthetic_members(incident)):
        shown = ", ".join(synthetic[:_MAX_REPORTED_IDS])
        more = len(synthetic) - _MAX_REPORTED_IDS
        suffix = f" (+{more} more)" if more > 0 else ""
        return _reject(
            Rejected(
                RejectCode.SYNTHETIC_NOT_ALLOWED,
                f"synthetic data is not published to this OpenCTI (allow_synthetic is off): "
                f"{shown}{suffix}",
                violations,
            ),
            incident.id,
        )

    if violations:
        logger.warning(
            "incident admitted with integrity violations",
            extra={
                "incident_id": incident.id,
                "violation_codes": sorted({str(v.code) for v in violations}),
            },
        )
    return Admitted(incident, violations)


def _check_version_header(headers: Mapping[str, object]) -> Rejected | None:
    if HEADER_UDM_VERSION not in headers:
        return Rejected(
            RejectCode.UDM_VERSION_MISSING, f"message has no {HEADER_UDM_VERSION} header"
        )
    value = headers[HEADER_UDM_VERSION]
    # pika hands AMQP long strings back as str, or as bytes when they are not valid UTF-8.
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if value != UDM_VERSION:
        echoed = repr(value)[:_MAX_HEADER_ECHO]
        return Rejected(
            RejectCode.UDM_VERSION_MISMATCH,
            f"{HEADER_UDM_VERSION} is {echoed}; this consumer reads {UDM_VERSION!r}",
        )
    return None


def _summarise(exc: ValidationError) -> str:
    """Field paths and messages only; ``include_input=False`` keeps hostile content out."""
    errors = exc.errors(include_url=False, include_input=False, include_context=False)
    parts = [
        f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}"
        for err in errors[:_MAX_REPORTED_ERRORS]
    ]
    more = len(errors) - _MAX_REPORTED_ERRORS
    if more > 0:
        parts.append(f"+{more} more")
    return f"{len(errors)} error(s): " + "; ".join(parts)


def _synthetic_members(incident: Incident) -> list[str]:
    """IDs of the incident and any member event or indicator whose origin is synthetic."""
    synthetic = [incident.id] if incident.origin is Origin.SYNTHETIC else []
    synthetic += [e.id for e in incident.events if e.origin is Origin.SYNTHETIC]
    synthetic += [i.id for i in incident.indicators if i.origin is Origin.SYNTHETIC]
    return synthetic


def _reject(rejected: Rejected, incident_id: str | None = None) -> Rejected:
    logger.warning(
        "udm message rejected",
        extra={
            "reject_code": str(rejected.code),
            "failure_class": str(rejected.failure),
            "incident_id": incident_id,
        },
    )
    return rejected
