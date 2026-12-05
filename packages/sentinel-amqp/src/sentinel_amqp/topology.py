"""Declare the v2 topology from :mod:`sentinel_udm.bus` (the same shape as ``sentinel-bus``).

For development and tests only. A deployment loads broker definitions instead, so no service user
needs ``configure`` permission. ``sentinel-declare-topology`` runs it with the URL from
the ``RABBITMQ_*`` variables (use an administrative user).
"""

from __future__ import annotations

import logging
import sys
from typing import Any

from sentinel_amqp.connection import connect
from sentinel_amqp.settings import AmqpSettings
from sentinel_udm import bus

logger = logging.getLogger(__name__)


def queue_arguments(stage: bus.Stage) -> dict[str, object]:
    return {
        "x-queue-type": bus.QUEUE_TYPE,
        "x-dead-letter-exchange": stage.dlx,
        "x-delivery-limit": bus.DELIVERY_LIMIT,
    }


def declare_stage(channel: Any, stage: bus.Stage) -> None:  # noqa: ANN401 - pika is untyped
    channel.exchange_declare(stage.exchange, exchange_type=stage.exchange_type, durable=True)
    channel.exchange_declare(stage.dlx, exchange_type=stage.dlx_type, durable=True)
    channel.queue_declare(
        stage.dead_letter_queue, durable=True, arguments={"x-queue-type": bus.QUEUE_TYPE}
    )
    channel.queue_bind(stage.dead_letter_queue, stage.dlx, routing_key="")
    for queue in stage.queues:
        channel.queue_declare(queue.name, durable=True, arguments=queue_arguments(stage))
        for binding in queue.bindings:
            channel.queue_bind(queue.name, stage.exchange, routing_key=binding)


def declare_topology(channel: Any) -> None:  # noqa: ANN401 - pika is untyped
    for stage in bus.STAGES:
        declare_stage(channel, stage)


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    connection = connect(AmqpSettings())  # RABBITMQ_* from the environment
    try:
        declare_topology(connection.channel())
    finally:
        connection.close()
    logger.info("topology v%s declared", bus.TOPOLOGY_VERSION)
    return 0
