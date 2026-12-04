"""Publisher contract and the one error type the entry point needs to know about."""

from __future__ import annotations

from typing import Any, Protocol


class Publisher(Protocol):
    """A sink for CloudEvents. Implementations must be safe under at-least-once delivery."""

    count: int

    def publish(self, event: dict[str, Any]) -> None: ...

    def close(self) -> None: ...


class PublisherError(RuntimeError):
    """Publishing failed after the configured retries. The message never carries credentials."""
