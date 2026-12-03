"""Simulated time. Generators never read the wall clock; they are handed simulated windows.

Modes:
- **batch** (`speed=None`): emit as fast as the publisher accepts; nothing sleeps.
- **real time / accelerated** (`speed=1.0`, `speed=60.0`, ...): pace publication so simulated
  time advances `speed` times faster than wall time.
- **paused**: `pause()` / `resume()` hold the simulated clock without losing position.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timedelta


class SimulationClock:
    def __init__(
        self,
        start: datetime,
        *,
        speed: float | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if start.tzinfo is None:
            raise ValueError("simulation start must be timezone-aware")
        if speed is not None and speed <= 0:
            raise ValueError("clock speed must be positive")
        self._start = start
        self._speed = speed
        self._monotonic = monotonic
        self._sleep = sleep
        self._wall_start = monotonic()
        self._paused_at: float | None = None

    @property
    def start(self) -> datetime:
        return self._start

    @property
    def paced(self) -> bool:
        return self._speed is not None

    def day_start(self, day: int) -> datetime:
        return self._start + timedelta(days=day)

    def now(self) -> datetime:
        """Current simulated time. In batch mode the clock does not advance on its own."""
        if self._speed is None:
            return self._start
        reference = self._paused_at if self._paused_at is not None else self._monotonic()
        return self._start + timedelta(seconds=(reference - self._wall_start) * self._speed)

    def pause(self) -> None:
        if self._paused_at is None:
            self._paused_at = self._monotonic()

    def resume(self) -> None:
        if self._paused_at is not None:
            self._wall_start += self._monotonic() - self._paused_at
            self._paused_at = None

    def wait_until(self, moment: datetime) -> None:
        """Block until simulated time reaches `moment` (no-op in batch mode)."""
        if self._speed is None:
            return
        target = self._wall_start + (moment - self._start).total_seconds() / self._speed
        delay = target - self._monotonic()
        if delay > 0:
            self._sleep(delay)
