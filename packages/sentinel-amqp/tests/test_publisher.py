from __future__ import annotations

from typing import Any

import pika
import pika.exceptions
import pytest

from sentinel_amqp.publisher import ConfirmPublisher, PublishError
from sentinel_udm.cloudevents import AmqpMessage

MESSAGE = AmqpMessage(body=b"{}", headers={"x-udm-version": "2"})


def test_confirm_mode_mandatory_persistent_and_headers(channel: Any) -> None:
    ConfirmPublisher(channel).publish(
        "sentinel.analysed", "incident.high", MESSAGE, message_id="m1"
    )
    assert channel.named("confirm_delivery")
    ((_, kwargs),) = channel.named("basic_publish")
    assert kwargs["mandatory"] is True
    assert kwargs["exchange"] == "sentinel.analysed"
    assert kwargs["routing_key"] == "incident.high"
    props = kwargs["properties"]
    assert props.delivery_mode == pika.DeliveryMode.Persistent.value
    assert props.message_id == "m1"
    assert props.headers == {"x-udm-version": "2"}
    assert props.content_type == "application/cloudevents+json; charset=utf-8"


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (pika.exceptions.UnroutableError([]), "unroutable"),
        (pika.exceptions.NackError([]), "nacked"),
    ],
)
def test_broker_refusals_raise_publish_error(
    channel: Any, error: BaseException, reason: str
) -> None:
    channel.fail_publish = error
    with pytest.raises(PublishError) as caught:
        ConfirmPublisher(channel).publish("x", "y", MESSAGE, message_id="m1")
    assert caught.value.reason == reason
