"""``sentinel-bridge``: publish incident bundles onto ``sentinel.incidents``.

It stands where the Rust correlator will stand (plan 0007 P4 to P6b) and follows the correlator's
publish contract (§3.6): a CloudEvents ``incident.correlated.v2`` message whose ``time`` is the
incident's ``end_time`` (so a replay is byte-identical), routing key ``incident.<severity>``,
``message_id`` = incident ID, persistent, mandatory, confirmed, with the ``x-udm-version`` and
``traceparent`` headers. Only ``source`` differs (``/sentinel/bridge``), so a replayed fixture is
never mistaken for correlator output.

It only replays fixtures, so it refuses anything that is not ``origin: synthetic`` and anything
that is not closed under reference (``check_integrity``). High and Critical must also pass
``check_wire``.
Bundles below Medium are skipped: the topology has no route for them.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

from pydantic import ValidationError

from sentinel_amqp.routing import routing_key, traceparent_for
from sentinel_udm import IncidentBundle, bus, check_integrity, check_wire
from sentinel_udm.cloudevents import build_incident_message, encode
from sentinel_udm.primitives import FORWARDED_SEVERITY_IDS

if TYPE_CHECKING:
    from sentinel_amqp.publisher import ConfirmPublisher
    from sentinel_udm.cloudevents import AmqpMessage

logger = logging.getLogger(__name__)

SOURCE: Final = "/sentinel/bridge"
MAX_FILE_BYTES: Final = 64 * 1024 * 1024


class BridgeError(ValueError):
    """A bundle the bridge refuses. The message names IDs and codes, never content."""


@dataclass(frozen=True, slots=True)
class Prepared:
    incident_id: str
    routing_key: str
    message: AmqpMessage


def load_bundles(paths: Sequence[Path]) -> Iterator[IncidentBundle]:
    """Bundles from ``.json`` files (one bundle) and ``.ndjson`` files, directories expanded."""
    for path in _expand(paths):
        if path.stat().st_size > MAX_FILE_BYTES:
            raise BridgeError(f"{path.name} is larger than {MAX_FILE_BYTES} bytes")
        text = path.read_text(encoding="utf-8")
        rows = text.splitlines() if path.suffix == ".ndjson" else [text]
        for number, row in enumerate(rows, start=1):
            if not row.strip():
                continue
            try:
                yield IncidentBundle.model_validate(json.loads(row))
            except (ValidationError, json.JSONDecodeError):
                raise BridgeError(f"{path.name}:{number} is not an incident bundle") from None


def _expand(paths: Sequence[Path]) -> Iterator[Path]:
    for path in paths:
        if path.is_dir():
            yield from sorted(p for p in path.iterdir() if p.suffix in {".json", ".ndjson"})
        else:
            yield path


def event_time(bundle: IncidentBundle) -> str:
    """The incident's ``end_time`` as a CloudEvents timestamp (UTC, milliseconds, ``Z``)."""
    moment = datetime.fromtimestamp(bundle.incident.end_time / 1000, tz=UTC)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def prepare(bundle: IncidentBundle, *, now: datetime | None = None) -> Prepared | None:
    """The message for ``bundle``; ``None`` if its severity has no route. ``now`` is unused: the
    event time is the incident's, so the same bundle always yields the same bytes.

    Raises :class:`BridgeError` for a bundle the bridge refuses.
    """
    del now
    if bundle.origin != "synthetic":
        raise BridgeError(f"{bundle.id}: the bridge replays synthetic bundles only")
    if violations := check_integrity(bundle):
        codes = sorted({str(v.code) for v in violations})
        raise BridgeError(f"{bundle.id}: integrity violations {', '.join(codes)}")
    severity = bundle.incident.severity_id
    if severity in FORWARDED_SEVERITY_IDS and (violations := check_wire(bundle)):
        codes = sorted({str(v.code) for v in violations})
        raise BridgeError(f"{bundle.id}: wire violations {', '.join(codes)}")
    key = routing_key(bus.INCIDENTS, severity)
    if key is None:
        return None
    message = build_incident_message(
        bundle,
        event_type=bus.CE_TYPE_INCIDENT_CORRELATED,  # type: ignore[arg-type]  # a Literal member
        source=SOURCE,
        time=event_time(bundle),
        traceparent=traceparent_for(bundle),
    )
    return Prepared(incident_id=bundle.id, routing_key=key, message=encode(message))


@dataclass(frozen=True, slots=True)
class Report:
    published: int
    skipped: int


def publish_all(
    bundles: Iterator[IncidentBundle], publisher: ConfirmPublisher | None, *, now: datetime
) -> Report:
    """Publish each bundle (``publisher`` ``None`` = dry run, envelopes to stdout)."""
    published = skipped = 0
    for bundle in bundles:
        prepared = prepare(bundle, now=now)
        if prepared is None:
            skipped += 1
            logger.info("skipped: severity has no route", extra={"incident_id": bundle.id})
            continue
        if publisher is None:
            sys.stdout.write(prepared.message.body.decode() + "\n")
        else:
            publisher.publish(
                bus.INCIDENTS.exchange,
                prepared.routing_key,
                prepared.message,
                message_id=prepared.incident_id,
            )
        published += 1
    return Report(published=published, skipped=skipped)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bridge", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    pub = sub.add_parser("publish", help="publish bundle files or directories")
    pub.add_argument("paths", nargs="+", type=Path)
    pub.add_argument("--dry-run", action="store_true", help="print envelopes, publish nothing")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(message)s")
    args = _parser().parse_args(argv)
    now = datetime.now(UTC)
    try:
        if args.dry_run:
            report = publish_all(load_bundles(args.paths), None, now=now)
        else:
            report = _publish_live(args.paths, now)
    except BridgeError as exc:
        logger.error("refused: %s", exc)  # noqa: TRY400 - the reason is the whole story
        return 2
    logger.info("bridge done: %d published, %d skipped", report.published, report.skipped)
    return 0


def _publish_live(paths: Sequence[Path], now: datetime) -> Report:
    from sentinel_amqp.connection import connect  # noqa: PLC0415 - dry runs need no broker
    from sentinel_amqp.publisher import ConfirmPublisher  # noqa: PLC0415
    from sentinel_amqp.settings import AmqpSettings  # noqa: PLC0415

    connection = connect(AmqpSettings())  # RABBITMQ_* from the environment
    try:
        return publish_all(load_bundles(paths), ConfirmPublisher(connection.channel()), now=now)
    finally:
        connection.close()
