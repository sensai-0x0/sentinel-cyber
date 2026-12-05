"""The analysis service on the bus: ``sentinel.incidents.analysis`` in, ``sentinel.analysed`` out.

For each delivery:

1. **Admission** (no parsing of content beyond the contract): size, content type,
   ``x-udm-version``, a valid ``incident.correlated.v2`` message whose envelope matches its bundle.
   A message that fails is **rejected** to ``sentinel.incidents.dlx``: it can never succeed, and
   the dead-letter queue keeps it visible.
2. **Analysis** by the :class:`~sentinel_analysis.orchestrator.Orchestrator`.
3. **Fail open** (invariant 1): if analysis itself breaks, or its output would not be closed under
   reference, the *original* bundle is forwarded at its rule severity with a ``triage_reasons``
   entry naming the failure. A Critical is never dropped for an internal error.
4. **Publish** an ``incident.analysed.v2`` message to ``sentinel.analysed`` with routing key
   ``incident.<severity>``, keeping the incoming ``traceparent``, when a queue subscribes to that
   key (High and Critical today; a Medium is analysed and acknowledged, not published). The
   delivery is acknowledged only after the broker confirms the publish; if the publish fails it
   is requeued (the quorum queue's delivery limit then dead-letters a message that keeps
   failing).

Every log line carries IDs, codes and outcomes, never content.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final

from pydantic import ValidationError

from sentinel_amqp.consumer import Decision, Delivery, Handler
from sentinel_amqp.publisher import PublishError
from sentinel_amqp.routing import routing_key
from sentinel_udm import IncidentBundle, bus, check_integrity, dump
from sentinel_udm.cloudevents import (
    AmqpMessage,
    IncidentMessage,
    build_incident_message,
    encode,
    envelope_problems,
    is_structured_content_type,
    parse_incident_message,
)
from sentinel_udm.primitives import FORWARDED_SEVERITY_IDS, UDM_VERSION

if TYPE_CHECKING:
    from sentinel_amqp.publisher import ConfirmPublisher
    from sentinel_analysis.orchestrator import AnalysisResult, Orchestrator

logger = logging.getLogger(__name__)

SOURCE: Final = "/sentinel/analysis"
DEFAULT_MAX_MESSAGE_BYTES: Final = 8 * 1024 * 1024 - 256 * 1024
"""Below the connector's 8 MiB admission limit, leaving room for a fail-open reason or notes."""


@dataclass(frozen=True, slots=True)
class Outgoing:
    incident_id: str
    routing_key: str
    message: AmqpMessage

    forwarded: bool
    """High or Critical: published. A Medium has no subscriber on ``sentinel.analysed`` (only the
    connector binds, to High and Critical), so it is analysed and acknowledged, not published: a
    mandatory publish would come back unroutable and loop to the dead-letter queue. Decided by
    severity, never by binding strings, so no binding change can silently stop a Critical."""


@dataclass(frozen=True, slots=True)
class Handled:
    decision: Decision
    reason: str
    outgoing: Outgoing | None = None
    result: AnalysisResult | None = None


def fail_open(bundle: IncidentBundle, reason: str) -> IncidentBundle:
    """``bundle`` with one more triage reason saying analysis failed open. Severity unchanged."""
    data = dump(bundle)
    data["triage_reasons"] = [
        *data["triage_reasons"],
        f"analysis failed open ({reason}); forwarded at rule severity without agent notes",
    ]
    return IncidentBundle.model_validate(data)


class AnalysisService:
    def __init__(
        self,
        orchestrator: Orchestrator,
        *,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self._orchestrator = orchestrator
        self._max_message_bytes = max_message_bytes
        self._clock = clock
        self._loop = loop or asyncio.new_event_loop()

    def close(self) -> None:
        self._loop.close()

    def handle(self, delivery: Delivery) -> Handled:
        refusal = self._admission_refusal(delivery)
        if refusal is not None:
            logger.warning(
                "rejected to dead letters",
                extra={"message_id": delivery.message_id, "reason": refusal},
            )
            return Handled(Decision.REJECT, refusal)
        message = parse_incident_message(delivery.body)
        bundle = message.data
        result: AnalysisResult | None = None
        if violations := check_integrity(bundle):
            codes = " ".join(sorted({str(v.code) for v in violations}))
            logger.warning(
                "input not closed under reference; forwarded without analysis",
                extra={"incident_id": bundle.id, "codes": codes},
            )
            return self._outgoing(
                message, fail_open(bundle, f"input_integrity {codes}"), None, delivery
            )
        try:
            result = self._loop.run_until_complete(self._orchestrator.analyse(bundle))
            out = result.bundle
            if check_integrity(out):
                out = fail_open(bundle, "integrity")
        except Exception as exc:  # noqa: BLE001 - fail open: never drop an incident
            logger.error(  # noqa: TRY400 - no traceback: it can carry event content
                "analysis failed open",
                extra={"incident_id": bundle.id, "error_type": type(exc).__name__},
            )
            out = fail_open(bundle, f"internal_error {type(exc).__name__}")
        return self._outgoing(message, out, result, delivery)

    def _outgoing(
        self,
        message: IncidentMessage,
        out: IncidentBundle,
        result: AnalysisResult | None,
        delivery: Delivery,
    ) -> Handled:
        key = routing_key(bus.ANALYSED, out.incident.severity_id)
        if key is None:
            if out.incident.severity_id in FORWARDED_SEVERITY_IDS:
                # Never ack a High or Critical that cannot be published: dead-letter it, visibly.
                logger.error("no route for a forwarded severity", extra={"incident_id": out.id})
                return Handled(Decision.REJECT, "no_route_forwarded", result=result)
            return Handled(Decision.ACK, "no_route", result=result)
        analysed = build_incident_message(
            out,
            event_type=bus.CE_TYPE_INCIDENT_ANALYSED,  # type: ignore[arg-type]  # Literal member
            source=SOURCE,
            time=self._clock()
            .astimezone(UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            traceparent=message.traceparent,
        )
        tracestate = delivery.headers.get(bus.HEADER_TRACESTATE)
        outgoing = Outgoing(
            incident_id=out.id,
            routing_key=key,
            message=encode(
                analysed, tracestate=tracestate if isinstance(tracestate, str) else None
            ),
            forwarded=out.incident.severity_id in FORWARDED_SEVERITY_IDS,
        )
        return Handled(Decision.ACK, "analysed", outgoing=outgoing, result=result)

    def _admission_refusal(self, delivery: Delivery) -> str | None:  # noqa: PLR0911 - a checklist
        if len(delivery.body) > self._max_message_bytes:
            return "oversized"
        if not is_structured_content_type(delivery.content_type):
            return "unsupported_content_type"
        if delivery.headers.get(bus.HEADER_UDM_VERSION) != UDM_VERSION:
            return "unsupported_version"
        try:
            message = parse_incident_message(delivery.body)
        except ValidationError:
            return "malformed"
        if message.type != bus.CE_TYPE_INCIDENT_CORRELATED:
            return "unexpected_type"
        if envelope_problems(message):
            return "envelope_mismatch"
        return None


def _direct[T](work: Callable[[], T]) -> T:
    return work()


def make_handler(
    service: AnalysisService,
    publisher: ConfirmPublisher,
    *,
    pump: Callable[[Callable[[], Handled]], Handled] = _direct,
) -> Handler:
    """The consumer handler: analyse, publish confirmed, then let the consumer ack.

    ``pump`` runs the analysis; ``serve`` passes
    :func:`~sentinel_amqp.consumer.run_pumping` so the connection keeps answering heartbeats
    during a long model call. The publish always happens on the consumer's thread.
    """

    def handler(delivery: Delivery) -> Decision:
        handled = pump(lambda: service.handle(delivery))
        if handled.outgoing is not None and not handled.outgoing.forwarded:
            logger.info(
                "analysed; no subscriber for this severity on sentinel.analysed",
                extra={
                    "incident_id": handled.outgoing.incident_id,
                    "routing_key": handled.outgoing.routing_key,
                },
            )
        elif handled.outgoing is not None:
            try:
                publisher.publish(
                    bus.ANALYSED.exchange,
                    handled.outgoing.routing_key,
                    handled.outgoing.message,
                    message_id=handled.outgoing.incident_id,
                )
            except PublishError as exc:
                logger.warning(
                    "publish failed; requeued",
                    extra={"incident_id": handled.outgoing.incident_id, "reason": exc.reason},
                )
                return Decision.REQUEUE
        logger.info(
            "incident handled",
            extra={
                "message_id": delivery.message_id,
                "reason": handled.reason,
                "applied": handled.result.applied if handled.result else 0,
            },
        )
        return handled.decision

    return handler
