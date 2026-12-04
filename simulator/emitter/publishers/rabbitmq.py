"""RabbitMQ publisher: CloudEvents (AMQP binding) onto the sentinel.raw exchange."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import pika
from pika.adapters.blocking_connection import BlockingChannel
from pika.exceptions import AMQPError

from emitter.config import BrokerSettings
from emitter.envelope import routing_key
from emitter.publishers.base import PublisherError

LOG = logging.getLogger(__name__)
_RECONNECT_BACKOFF_SECONDS = 0.5

# The bus contract (schemas/bus-topology.v2.json; the UDM version is schemas/udm/v2 UdmVersion).
# The pipeline dead-letters a record whose content type is not exactly this, or whose
# x-udm-version is absent or not current. tests/test_publisher_contract.py pins all three.
CONTENT_TYPE = "application/cloudevents+json; charset=utf-8"
HEADER_UDM_VERSION = "x-udm-version"
UDM_VERSION = "2"


def publish_properties() -> pika.BasicProperties:
    """The AMQP properties of every record: persistent, with the contract's content type and
    UDM version header."""
    return pika.BasicProperties(
        content_type=CONTENT_TYPE,
        headers={HEADER_UDM_VERSION: UDM_VERSION},
        delivery_mode=pika.DeliveryMode.Persistent,
    )


class RabbitMqPublisher:
    """Publish persistent CloudEvents with publisher confirms and bounded retries.

    The exchange is owned by the bus topology; this publisher never declares it. The simulator's
    broker user may only publish to `sentinel.raw` (ADR 0005).
    """

    def __init__(self, settings: BrokerSettings) -> None:
        self._settings = settings
        self._connection: pika.BlockingConnection | None = None
        self._channel: BlockingChannel | None = None
        self.count = 0

    def _connect(self) -> None:
        try:
            parameters = pika.URLParameters(self._settings.amqp_url.get_secret_value())
        except ValueError:
            # The parser's message can echo the URL, credentials included. Say only what to fix.
            raise PublisherError("SENTINEL_EMITTER_AMQP_URL is not a valid AMQP URL") from None
        # Bound every socket read, including the wait for a publisher confirm.
        parameters.socket_timeout = self._settings.confirm_timeout_seconds
        self._connection = pika.BlockingConnection(parameters)
        self._channel = self._connection.channel()
        self._channel.confirm_delivery()

    def _disconnect(self) -> None:
        connection, self._connection = self._connection, None
        self._channel = None
        if connection is not None and connection.is_open:
            try:
                connection.close()
            except AMQPError:
                LOG.warning("closing the RabbitMQ connection failed; continuing")

    def publish(self, event: dict[str, Any]) -> None:
        body = json.dumps(event, separators=(",", ":")).encode()
        properties = publish_properties()
        for attempt in range(self._settings.max_retries + 1):
            try:
                if self._channel is None:
                    self._connect()
                channel = self._channel
                if channel is None:
                    raise PublisherError("RabbitMQ channel was not opened")
                channel.basic_publish(
                    exchange=self._settings.exchange,
                    routing_key=routing_key(event),
                    body=body,
                    properties=properties,
                    mandatory=True,
                )
            except (AMQPError, OSError) as error:
                self._disconnect()
                if attempt >= self._settings.max_retries:
                    raise PublisherError(
                        f"RabbitMQ publish failed after {attempt + 1} attempts"
                    ) from error
                LOG.warning(
                    "RabbitMQ publish failed (attempt %d/%d); reconnecting",
                    attempt + 1,
                    self._settings.max_retries + 1,
                )
                time.sleep(_RECONNECT_BACKOFF_SECONDS * (attempt + 1))
            else:
                self.count += 1
                return
        raise PublisherError("RabbitMQ publish failed")  # unreachable, keeps the type checker happy

    def close(self) -> None:
        self._disconnect()
