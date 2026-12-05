"""``sentinel-tap``: drain a queue and print one summary line (JSON) per message.

A development stand-in for the connector's consume loop (and for dead-letter inspection). It prints
IDs, types, severities, note counts and analyst names, never event content. It **drains** what it
reads (acks it), so it needs both an explicit ``--queue`` and ``--drain``: run it only against a
disposable broker. It cannot peek safely: a requeue counts toward the quorum queue's delivery
limit, so repeated peeks would dead-letter the incidents they looked at.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError

from sentinel_amqp.consumer import Decision, Delivery, consume
from sentinel_udm import bus
from sentinel_udm.cloudevents import parse_incident_message


def summarise(delivery: Delivery) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "routing_key": delivery.routing_key,
        "message_id": delivery.message_id,
        "redelivered": delivery.redelivered,
        "x-udm-version": delivery.headers.get(bus.HEADER_UDM_VERSION),
        "dead": bus.HEADER_X_DEATH in delivery.headers,
    }
    try:
        message = parse_incident_message(delivery.body)
    except ValidationError:
        summary["parsed"] = False
        return summary
    bundle = message.data
    notes = bundle.analysis or ()
    summary.update(
        parsed=True,
        type=message.type.rsplit(".", 2)[-2],
        incident_id=bundle.id,
        severity_id=bundle.incident.severity_id,
        members={
            "events": len(bundle.events),
            "findings": len(bundle.findings),
            "entities": len(bundle.entities),
            "indicators": len(bundle.indicators),
        },
        notes=len(notes),
        note_ids=[n.id for n in notes],
        analysts=[n.analyst.name for n in notes],
        triage_reasons=len(bundle.triage_reasons),
    )
    return summary


def _handler(delivery: Delivery) -> Decision:
    sys.stdout.write(json.dumps(summarise(delivery), sort_keys=True) + "\n")
    sys.stdout.flush()
    return Decision.ACK


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    parser = argparse.ArgumentParser(prog="sentinel-tap", description=__doc__.splitlines()[0])
    parser.add_argument("--queue", required=True)
    parser.add_argument("--max", type=int, default=None, dest="max_messages")
    parser.add_argument("--idle-timeout", type=float, default=5.0)
    parser.add_argument(
        "--drain", action="store_true", help="required: acknowledge (remove) what is read"
    )
    args = parser.parse_args(argv)
    if not args.drain:
        parser.error("sentinel-tap removes what it reads; pass --drain on a disposable broker")

    from sentinel_amqp.connection import connect  # noqa: PLC0415
    from sentinel_amqp.settings import AmqpSettings  # noqa: PLC0415

    connection = connect(AmqpSettings())  # RABBITMQ_* from the environment
    try:
        consume(
            connection.channel(),
            args.queue,
            _handler,
            max_messages=args.max_messages,
            idle_timeout_secs=args.idle_timeout,
        )
    finally:
        connection.close()
    return 0
