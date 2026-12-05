from __future__ import annotations

import time
from typing import Any

import pytest

from sentinel_amqp.consumer import Decision, Delivery, consume, decide, run_pumping, settle


def _boom(_: Delivery) -> Decision:
    raise RuntimeError("attacker text must not be logged")


def test_a_raising_handler_requeues_and_logs_only_the_type(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert decide(_boom, Delivery(body=b"", content_type=None)) is Decision.REQUEUE
    assert "attacker text" not in caplog.text
    assert any(getattr(r, "error_type", None) == "RuntimeError" for r in caplog.records)


@pytest.mark.parametrize(
    ("decision", "call", "kwargs"),
    [
        (Decision.ACK, "basic_ack", {"delivery_tag": 7}),
        (Decision.REJECT, "basic_reject", {"delivery_tag": 7, "requeue": False}),
        (Decision.REQUEUE, "basic_nack", {"delivery_tag": 7, "requeue": True}),
    ],
)
def test_settle(channel: Any, decision: Decision, call: str, kwargs: dict[str, object]) -> None:
    settle(channel, 7, decision)
    assert channel.named(call) == [((), kwargs)]


def test_consume_settles_each_message_then_stops_when_idle(channel: Any, frame: Any) -> None:
    channel.inbox = [
        frame(1, b"1", message_id="a", headers={"x-udm-version": "2"}),
        frame(2, b"2", redelivered=True, message_id="b"),
    ]
    seen: list[Delivery] = []

    def handler(delivery: Delivery) -> Decision:
        seen.append(delivery)
        return Decision.ACK if delivery.message_id == "a" else Decision.REJECT

    settled = consume(
        channel, "q", handler, idle_timeout_secs=0, install_signal_handlers=False, prefetch=4
    )
    assert settled == 2
    assert channel.named("basic_qos") == [((), {"prefetch_count": 4})]
    assert [d.message_id for d in seen] == ["a", "b"]
    assert seen[0].headers == {"x-udm-version": "2"}
    assert seen[1].redelivered is True
    assert channel.named("basic_ack") == [((), {"delivery_tag": 1})]
    assert channel.named("basic_reject") == [((), {"delivery_tag": 2, "requeue": False})]
    assert channel.named("cancel")


def test_consume_stops_at_max_messages(channel: Any, frame: Any) -> None:
    channel.inbox = [frame(i) for i in range(1, 4)]
    settled = consume(
        channel, "q", lambda _: Decision.ACK, max_messages=2, install_signal_handlers=False
    )
    assert settled == 2


class _Connection:
    def __init__(self) -> None:
        self.pumped = 0

    def process_data_events(self, time_limit: float) -> None:
        self.pumped += 1
        time.sleep(time_limit)


def test_run_pumping_keeps_the_connection_alive_while_work_runs() -> None:
    connection = _Connection()

    def work() -> str:
        time.sleep(0.05)
        return "done"

    assert run_pumping(connection, work, poll_secs=0.01) == "done"
    assert connection.pumped >= 2


def test_run_pumping_reraises_the_work_error() -> None:
    def work() -> str:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        run_pumping(_Connection(), work, poll_secs=0.01)
