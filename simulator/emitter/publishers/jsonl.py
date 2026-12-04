"""NDJSON publisher: one CloudEvent per line, for offline runs and replay."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO


class JsonlPublisher:
    """Write CloudEvents as newline-delimited JSON. `None` means stdout."""

    def __init__(self, path: Path | None) -> None:
        self._owns_stream = path is not None
        if path is None:
            self._stream: TextIO = sys.stdout
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._stream = path.open("w", encoding="utf-8", newline="\n")
        self.count = 0

    def publish(self, event: dict[str, Any]) -> None:
        self._stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False))
        self._stream.write("\n")
        self.count += 1

    def close(self) -> None:
        if self._owns_stream:
            self._stream.close()
        else:
            self._stream.flush()
