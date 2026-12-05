"""Sentinel's RabbitMQ edge in Python: confirmed publishing, at-least-once consuming, topology."""

from __future__ import annotations

from sentinel_amqp.consumer import Decision, Delivery, consume
from sentinel_amqp.publisher import ConfirmPublisher, PublishError
from sentinel_amqp.settings import AmqpSettings

__all__ = [
    "AmqpSettings",
    "ConfirmPublisher",
    "Decision",
    "Delivery",
    "PublishError",
    "consume",
]
