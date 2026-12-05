"""Publish with broker confirmation (ADR 0005: ack upstream only after the output is confirmed).

:class:`ConfirmPublisher` puts its channel in confirm mode and publishes every message
``mandatory`` and persistent. ``publish`` returns only once the broker has confirmed the message;
an unroutable or nacked message raises :class:`PublishError`, so a caller never acknowledges its
input for an output the broker did not take.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import pika
import pika.exceptions

if TYPE_CHECKING:
    from sentinel_udm.cloudevents import AmqpMessage

logger = logging.getLogger(__name__)


class PublishError(RuntimeError):
    """The broker did not take the message. ``reason`` is a fixed code, never content."""

    def __init__(self, reason: str, exchange: str, routing_key: str) -> None:
        super().__init__(f"{reason}: exchange {exchange} routing key {routing_key}")
        self.reason = reason


class ConfirmPublisher:
    def __init__(self, channel: Any) -> None:  # noqa: ANN401 - pika is untyped
        channel.confirm_delivery()
        self._channel = channel

    def publish(
        self, exchange: str, routing_key: str, message: AmqpMessage, *, message_id: str
    ) -> None:
        properties = pika.BasicProperties(
            content_type=message.content_type,
            delivery_mode=pika.DeliveryMode.Persistent,
            headers=dict(message.headers),
            message_id=message_id,
        )
        try:
            self._channel.basic_publish(
                exchange=exchange,
                routing_key=routing_key,
                body=message.body,
                properties=properties,
                mandatory=True,
            )
        except pika.exceptions.UnroutableError:
            raise PublishError("unroutable", exchange, routing_key) from None
        except pika.exceptions.NackError:
            raise PublishError("nacked", exchange, routing_key) from None
        except (pika.exceptions.AMQPConnectionError, pika.exceptions.AMQPChannelError):
            raise PublishError("connection_lost", exchange, routing_key) from None
        logger.info(
            "published",
            extra={"exchange": exchange, "routing_key": routing_key, "message_id": message_id},
        )
