"""Admission policy for messages consumed from ``sentinel.analysed.opencti`` (ADR 0005, 0006).

``admit`` decides, before anything reaches OpenCTI, whether one bus message is published.
Cheapest and most hostile-input-proof checks first:

1. Size: a body above ``max_message_bytes`` is refused unparsed.
2. ``x-udm-version`` header must be present and equal :data:`sentinel_udm.UDM_VERSION`.
3. AMQP ``content_type`` must be CloudEvents structured mode (``bus.CONTENT_TYPE``).
4. The body must parse as an :class:`~sentinel_udm.cloudevents.IncidentMessage` of type
   ``incident.analysed.v2`` (this queue only carries analysed bundles) whose envelope agrees with
   the bundle it carries (``id``, ``subject``, ``sentinelorigin``).
5. :func:`~sentinel_udm.integrity.check_wire`. Severity other than High (4) or Critical (5) is
   rejected. Any other violation is *not* a reason to drop: the bundle is admitted with the
   violations as warnings, which the publisher adds as triage reasons (fail open for
   visibility, invariant 1), at most :data:`MAX_WARNING_REASONS` of them plus a count.
6. Origin: synthetic data never reaches OpenCTI unless ``allow_synthetic`` is set. The check
   covers the envelope and every member that carries an origin label (events, findings, the
   incident, indicators), so synthetic content cannot ride inside a production bundle.

Every rejection is :attr:`FailureClass.PERMANENT`: redelivering the same bytes cannot succeed,
so the consumer dead-letters it (``basic_reject(requeue=False)``) with ``reason``.
Reasons and log fields carry IDs, codes, sizes and field paths only, never event content.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Protocol

from pydantic import ValidationError

from sentinel_udm import UDM_VERSION, bus
from sentinel_udm.cloudevents import (
    IncidentMessage,
    envelope_problems,
    is_structured_content_type,
    parse_incident_message,
)
from sentinel_udm.integrity import Violation, ViolationCode, check_wire

if TYPE_CHECKING:
    from collections.abc import Mapping

    from sentinel_udm import IncidentBundle

logger = logging.getLogger(__name__)

_MAX_REPORTED_ERRORS: Final = 5
_MAX_REPORTED_IDS: Final = 5
_MAX_HEADER_ECHO: Final = 40
_SYNTHETIC: Final = "synthetic"
MAX_WARNING_REASONS: Final = 20
"""Integrity warnings listed one by one in triage reasons; the rest are counted in one line."""


class FailureClass(StrEnum):
    """How the consumer must settle a message it could not publish."""

    RETRYABLE = "retryable"  # basic_nack(requeue=True), with backoff
    PERMANENT = "permanent"  # basic_reject(requeue=False): dead-letter with a reason


class RejectCode(StrEnum):
    MESSAGE_TOO_LARGE = "message_too_large"
    UDM_VERSION_MISSING = "udm_version_missing"
    UDM_VERSION_MISMATCH = "udm_version_mismatch"
    CONTENT_TYPE_MISMATCH = "content_type_mismatch"
    INVALID_PAYLOAD = "invalid_payload"
    EVENT_TYPE_MISMATCH = "event_type_mismatch"
    ENVELOPE_MISMATCH = "envelope_mismatch"
    SEVERITY_NOT_FORWARDABLE = "severity_not_forwardable"
    SYNTHETIC_NOT_ALLOWED = "synthetic_not_allowed"


class AdmissionSettings(Protocol):
    """The slice of :class:`~sentinel_cti.settings.OpenCTISettings` admission depends on."""

    @property
    def allow_synthetic(self) -> bool: ...

    @property
    def max_message_bytes(self) -> int: ...


@dataclass(frozen=True, slots=True)
class Admitted:
    message: IncidentMessage
    warnings: tuple[Violation, ...] = ()

    @property
    def bundle(self) -> IncidentBundle:
        return self.message.data

    @property
    def triage_reasons(self) -> tuple[str, ...]:
        """The bundle's own reasons, plus the first :data:`MAX_WARNING_REASONS` integrity
        warnings and, if there are more, one line counting the rest."""
        listed = tuple(w.as_reason() for w in self.warnings[:MAX_WARNING_REASONS])
        more = len(self.warnings) - MAX_WARNING_REASONS
        tail = (f"+{more} more integrity warnings",) if more > 0 else ()
        return (*self.bundle.triage_reasons, *listed, *tail)


@dataclass(frozen=True, slots=True)
class Rejected:
    code: RejectCode
    reason: str
    violations: tuple[Violation, ...] = ()
    failure: FailureClass = FailureClass.PERMANENT


def admit(
    raw_message_body: bytes,
    headers: Mapping[str, object],
    settings: AdmissionSettings,
    *,
    content_type: str | None,
) -> Admitted | Rejected:
    """Decide whether one bus message may be published to OpenCTI. Never raises on bad input.

    ``content_type`` is the AMQP message property (``properties.content_type`` in pika).
    """
    if (problem := _check_transport(raw_message_body, headers, settings, content_type)) is not None:
        return _reject(problem)
    try:
        message = parse_incident_message(raw_message_body)
    except ValidationError as exc:
        return _reject(
            Rejected(
                RejectCode.INVALID_PAYLOAD,
                f"payload is not a valid UDM v{UDM_VERSION} IncidentMessage: {_summarise(exc)}",
            )
        )
    violations = tuple(check_wire(message.data))
    if (problem := _check_content(message, violations, settings)) is not None:
        return _reject(problem, message.data.id)
    if violations:
        logger.warning(
            "incident admitted with integrity violations",
            extra={
                "incident_id": message.data.id,
                "violation_codes": sorted({str(v.code) for v in violations}),
            },
        )
    return Admitted(message, violations)


def _check_transport(
    body: bytes,
    headers: Mapping[str, object],
    settings: AdmissionSettings,
    content_type: str | None,
) -> Rejected | None:
    """Size, version header and content type: everything checked before the body is parsed."""
    size = len(body)
    if size > settings.max_message_bytes:
        return Rejected(
            RejectCode.MESSAGE_TOO_LARGE,
            f"message is {size} bytes; the limit is {settings.max_message_bytes}",
        )
    if (version_problem := _check_version_header(headers)) is not None:
        return version_problem
    if not is_structured_content_type(content_type):
        echoed = repr(content_type)[:_MAX_HEADER_ECHO]
        return Rejected(
            RejectCode.CONTENT_TYPE_MISMATCH,
            f"content_type is {echoed}; expected {bus.CONTENT_TYPE!r}",
        )
    return None


def _check_content(
    message: IncidentMessage, violations: tuple[Violation, ...], settings: AdmissionSettings
) -> Rejected | None:
    """Event type, envelope consistency, forwardable severity and the origin policy."""
    bundle = message.data
    if message.type != bus.CE_TYPE_INCIDENT_ANALYSED:
        return Rejected(
            RejectCode.EVENT_TYPE_MISMATCH,
            f"message {message.id} has type {message.type}; this queue publishes only "
            f"{bus.CE_TYPE_INCIDENT_ANALYSED}",
        )
    if problems := envelope_problems(message):
        return Rejected(RejectCode.ENVELOPE_MISMATCH, "; ".join(problems))
    if any(v.code is ViolationCode.SEVERITY_NOT_FORWARDABLE for v in violations):
        return Rejected(
            RejectCode.SEVERITY_NOT_FORWARDABLE,
            f"incident {bundle.id} has severity_id {bundle.incident.severity_id}; "
            "only High (4) and Critical (5) are published",
            violations,
        )
    if not settings.allow_synthetic and (synthetic := _synthetic_objects(message)):
        shown = ", ".join(synthetic[:_MAX_REPORTED_IDS])
        more = len(synthetic) - _MAX_REPORTED_IDS
        suffix = f" (+{more} more)" if more > 0 else ""
        return Rejected(
            RejectCode.SYNTHETIC_NOT_ALLOWED,
            "synthetic data is not published to this OpenCTI (allow_synthetic is off): "
            f"{shown}{suffix}",
            violations,
        )
    return None


def _check_version_header(headers: Mapping[str, object]) -> Rejected | None:
    if bus.HEADER_UDM_VERSION not in headers:
        return Rejected(
            RejectCode.UDM_VERSION_MISSING, f"message has no {bus.HEADER_UDM_VERSION} header"
        )
    value = headers[bus.HEADER_UDM_VERSION]
    # pika hands AMQP long strings back as str, or as bytes when they are not valid UTF-8.
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if value != UDM_VERSION:
        echoed = repr(value)[:_MAX_HEADER_ECHO]
        return Rejected(
            RejectCode.UDM_VERSION_MISMATCH,
            f"{bus.HEADER_UDM_VERSION} is {echoed}; this consumer reads {UDM_VERSION!r}",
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


def _synthetic_objects(message: IncidentMessage) -> list[str]:
    """IDs of the bundle and any member whose origin is synthetic, envelope first."""
    bundle = message.data
    synthetic: list[str] = []
    if _SYNTHETIC in {message.sentinelorigin, bundle.origin}:
        synthetic.append(bundle.id)
    labelled = [*bundle.events, *bundle.findings, bundle.incident]
    synthetic += [m.uid for m in labelled if m.metadata.origin == _SYNTHETIC]
    synthetic += [i.id for i in bundle.indicators if i.origin == _SYNTHETIC]
    return list(dict.fromkeys(synthetic))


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
