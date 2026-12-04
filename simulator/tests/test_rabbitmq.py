"""Integration: the RabbitMQ publisher confirms delivery and preserves the event.

Opt-in: needs a live broker in `SENTINEL_EMITTER_AMQP_URL`. The test declares a throwaway
exchange and queue, so it never touches `sentinel.raw`.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pika
import pytest

from emitter import envelope
from emitter.config import BrokerSettings
from emitter.publishers import RabbitMqPublisher, rabbitmq

pytestmark = pytest.mark.integration
URL_ENV = "SENTINEL_EMITTER_AMQP_URL"


@pytest.fixture
def topic() -> Iterator[tuple[str, str, str]]:
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"{URL_ENV} is not set")
    suffix = uuid.uuid4().hex[:12]
    exchange = f"sentinel.test.{suffix}"
    queue = f"sentinel.test.{suffix}"
    connection = pika.BlockingConnection(pika.URLParameters(url))
    channel = connection.channel()
    channel.exchange_declare(exchange, exchange_type="topic", durable=True)
    channel.queue_declare(queue, durable=True)
    channel.queue_bind(queue, exchange, routing_key="#")
    channel.close()
    connection.close()
    try:
        yield url, exchange, queue
    finally:
        connection = pika.BlockingConnection(pika.URLParameters(url))
        channel = connection.channel()
        channel.queue_delete(queue)
        channel.exchange_delete(exchange)
        connection.close()


def test_publisher_confirms_and_preserves_the_event(topic: tuple[str, str, str]) -> None:
    url, exchange, queue = topic
    publisher = RabbitMqPublisher(BrokerSettings(amqp_url=url, exchange=exchange))
    event = envelope.build(
        simulation_id="TEST-ENTERPRISE-001",
        sequence=1,
        source_type="sysmon",
        time=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        data={"winlog": {"event_id": 1}},
    )
    try:
        publisher.publish(event)
    finally:
        publisher.close()
    assert publisher.count == 1

    connection = pika.BlockingConnection(pika.URLParameters(url))
    try:
        method, properties, body = connection.channel().basic_get(queue, auto_ack=True)
    finally:
        connection.close()
    assert method is not None
    assert body is not None
    assert properties is not None
    assert json.loads(body) == event
    assert properties.content_type == rabbitmq.CONTENT_TYPE
    assert properties.headers == {rabbitmq.HEADER_UDM_VERSION: rabbitmq.UDM_VERSION}
    assert properties.delivery_mode == pika.DeliveryMode.Persistent
