from __future__ import annotations

from typing import Any

from sentinel_amqp.topology import declare_topology, queue_arguments
from sentinel_udm import bus


def test_every_stage_declared_with_quorum_dlx_and_bindings(channel: Any) -> None:
    declare_topology(channel)
    exchanges = {a[0]: k["exchange_type"] for a, k in channel.named("exchange_declare")}
    queues = {a[0]: k["arguments"] for a, k in channel.named("queue_declare")}
    binds = {(a[0], a[1], k["routing_key"]) for a, k in channel.named("queue_bind")}
    for stage in bus.STAGES:
        assert exchanges[stage.exchange] == "topic"
        assert exchanges[stage.dlx] == "fanout"
        assert queues[stage.dead_letter_queue] == {"x-queue-type": "quorum"}
        assert (stage.dead_letter_queue, stage.dlx, "") in binds
        for queue in stage.queues:
            assert queues[queue.name] == queue_arguments(stage)
            assert queues[queue.name]["x-dead-letter-exchange"] == stage.dlx
            assert queues[queue.name]["x-delivery-limit"] == bus.DELIVERY_LIMIT
            for binding in queue.bindings:
                assert (queue.name, stage.exchange, binding) in binds
    assert all(k["durable"] for _, k in channel.named("exchange_declare"))
    assert all(k["durable"] for _, k in channel.named("queue_declare"))
