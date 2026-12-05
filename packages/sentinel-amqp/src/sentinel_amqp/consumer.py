"""At-least-once consuming with manual settlement (ADR 0005).

The handler sees one :class:`Delivery` and returns a :class:`Decision`. It does its own downstream
publishing (confirmed) *before* returning ``ACK``, so a crash between the two causes a redelivery,
never a loss; deterministic IDs make the redelivery an upsert.

* ``ACK``: done.
* ``REJECT``: ``basic.reject`` without requeue. The broker dead-letters it to the stage's DLX.
  For input that can never succeed (malformed, wrong version, oversized).
* ``REQUEUE``: ``basic.nack`` with requeue. For transient failures (the downstream publish failed).
  The quorum queue's delivery limit (5) dead-letters a message that keeps failing.

A handler that raises is treated as ``REQUEUE``: the exception's *type* is logged, its message is
not (it can echo message content).
"""

from __future__ import annotations

import logging
import signal
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import StrEnum
from types import FrameType
from typing import Any, Final

from sentinel_udm import bus

logger = logging.getLogger(__name__)

INACTIVITY_POLL_SECS: Final = 1.0


class Decision(StrEnum):
    ACK = "ack"
    REJECT = "reject"
    REQUEUE = "requeue"


@dataclass(frozen=True, slots=True)
class Delivery:
    body: bytes
    content_type: str | None
    headers: Mapping[str, object] = field(default_factory=dict)
    message_id: str | None = None
    user_id: str | None = None
    redelivered: bool = False
    routing_key: str = ""


Handler = Callable[[Delivery], Decision]


def to_delivery(method: Any, properties: Any, body: bytes) -> Delivery:  # noqa: ANN401
    return Delivery(
        body=body,
        content_type=properties.content_type,
        headers=dict(properties.headers or {}),
        message_id=properties.message_id,
        user_id=properties.user_id,
        redelivered=bool(method.redelivered),
        routing_key=method.routing_key or "",
    )


def settle(channel: Any, delivery_tag: int, decision: Decision) -> None:  # noqa: ANN401
    if decision is Decision.ACK:
        channel.basic_ack(delivery_tag=delivery_tag)
    elif decision is Decision.REJECT:
        channel.basic_reject(delivery_tag=delivery_tag, requeue=False)
    else:
        channel.basic_nack(delivery_tag=delivery_tag, requeue=True)


def decide(handler: Handler, delivery: Delivery) -> Decision:
    """The handler's decision; ``REQUEUE`` if it raises (the fail-safe for the bus)."""
    try:
        return handler(delivery)
    except Exception as exc:  # noqa: BLE001 - the consumer boundary: never lose a message
        logger.error(  # noqa: TRY400 - no traceback: it can carry message content
            "handler raised; message requeued",
            extra={"message_id": delivery.message_id, "error_type": type(exc).__name__},
        )
        return Decision.REQUEUE


@dataclass
class _StopFlag:
    stopped: bool = False

    def stop(self, _signum: int = 0, _frame: FrameType | None = None) -> None:
        self.stopped = True


def consume(
    channel: Any,  # noqa: ANN401 - pika is untyped
    queue: str,
    handler: Handler,
    *,
    prefetch: int = bus.PREFETCH_COUNT,
    max_messages: int | None = None,
    idle_timeout_secs: float | None = None,
    install_signal_handlers: bool = True,
) -> int:
    """Consume ``queue`` until SIGTERM/SIGINT, ``max_messages`` or ``idle_timeout_secs``.

    Returns the number of messages settled.
    """
    flag = _StopFlag()
    if install_signal_handlers:
        signal.signal(signal.SIGTERM, flag.stop)
        signal.signal(signal.SIGINT, flag.stop)
    channel.basic_qos(prefetch_count=prefetch)
    settled = 0
    last_activity = time.monotonic()
    for method, properties, body in channel.consume(
        queue, auto_ack=False, inactivity_timeout=INACTIVITY_POLL_SECS
    ):
        if method is None:
            idle = time.monotonic() - last_activity
            if flag.stopped or (idle_timeout_secs is not None and idle >= idle_timeout_secs):
                break
            continue
        delivery = to_delivery(method, properties, body)
        decision = decide(handler, delivery)
        settle(channel, method.delivery_tag, decision)
        settled += 1
        last_activity = time.monotonic()
        logger.info(
            "settled",
            extra={"queue": queue, "message_id": delivery.message_id, "decision": str(decision)},
        )
        if flag.stopped or (max_messages is not None and settled >= max_messages):
            break
    channel.cancel()
    return settled


def run_pumping[T](
    connection: Any,  # noqa: ANN401 - pika is untyped
    work: Callable[[], T],
    *,
    poll_secs: float = 0.5,
) -> T:
    """Run ``work`` in a worker thread while this thread keeps the connection alive.

    A blocking connection answers broker heartbeats only while it processes I/O. A model call can
    take longer than the heartbeat window, after which the broker would close the connection and
    the incident would loop through redeliveries. ``work`` must not touch the connection: only this
    thread does (pika is not thread-safe).
    """
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinel-work") as pool:
        future = pool.submit(work)
        while not future.done():
            connection.process_data_events(time_limit=poll_secs)
        return future.result()
