"""A ``logging`` handler that writes one normalised JSON line per record.

The handler only gathers what the record already holds: its time, level, logger name, message
and ``extra`` fields. The Rust normaliser does the rest (UTC time, OpenTelemetry severity,
sanitising, redaction, limits). Object text never crosses into a log, because ``str(obj)`` can be
event content:

- ``extra`` values that are not JSON scalars are sent as ``<TypeName>``; containers become
  ``[structured]``.
- A message that is not a ``str`` becomes ``<TypeName>``.
- Format arguments are mapped before ``msg % args``: ``str``, ``int``, ``float``, ``bool`` and
  ``None`` keep their stdlib formatting (subclasses are reduced to the base value, so an overridden
  ``__str__`` never runs); anything else becomes ``<TypeName>``. A lone mapping argument is mapped
  value by value for ``%(name)s`` formats and is ``<TypeName>`` otherwise.
- An exception contributes its type name only: messages and tracebacks can quote content.
"""

from __future__ import annotations

import json
import logging
import math
import os
import sys
import time
from collections.abc import Mapping
from typing import IO, Any, Final

from sentinel_log._native import Normaliser

#: The environment variable holding the level name (``debug``, ``info``, ``warning``, ``error``).
FILTER_ENV: Final = "SENTINEL_LOG"

# Attributes every LogRecord has; anything else on a record came from ``extra``.
_STANDARD: Final = frozenset(vars(logging.LogRecord("", logging.INFO, "", 0, "", (), None))) | {
    "message",
    "asctime",
}
_I64: Final = 2**63
_FALLBACK: Final = (
    '{"log_version":1,"severity_text":"ERROR","body":"log handler failed (record withheld)"}'
)


def _value(value: object) -> object:
    """A JSON scalar for an ``extra`` value; anything else becomes ``<TypeName>``.

    Containers are sent empty: the normaliser writes ``[structured]`` for them, as it does for
    Rust, and their items never cross into the log.
    """
    if value is None or isinstance(value, bool | str):
        return value
    if isinstance(value, list | tuple | set | frozenset):
        return []
    if isinstance(value, dict):
        return {}
    if isinstance(value, int):
        return value if -_I64 <= value < _I64 else "<int out of range>"
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return f"<{type(value).__name__}>"


def _arg(value: object) -> object:
    """A format argument: a scalar keeps its stdlib formatting, anything else is ``<TypeName>``.

    Subclasses of ``str``, ``int`` and ``float`` (``StrEnum``, ``IntEnum``) are reduced to the base
    value, so an overridden ``__str__`` or ``__format__`` never runs.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        return int.__int__(value)
    if isinstance(value, float):
        return float.__float__(value)
    return f"<{type(value).__name__}>"


def _message(record: logging.LogRecord) -> str:
    """``msg % args`` as stdlib would, without ever calling ``str()`` on an object."""
    msg = record.msg
    text = str.__str__(msg) if isinstance(msg, str) else f"<{type(msg).__name__}>"
    args = record.args
    if not args:
        return text
    try:
        if isinstance(args, Mapping):  # logging passes a lone mapping argument as ``args`` itself
            if "%(" in text:
                return text % {key: _arg(value) for key, value in args.items()}
            return text % (_arg(args),)
        return text % tuple(_arg(arg) for arg in args)
    # Any failure: arguments that do not match the format (TypeError, ValueError, KeyError). A log
    # call must never raise at its call site; the format string alone is kept.
    except Exception:  # noqa: BLE001
        return text


def raw_json(record: logging.LogRecord) -> str:
    """The record as the JSON ``RawLog`` the Rust normaliser reads."""
    attributes: dict[str, object] = {
        key: _value(value) for key, value in vars(record).items() if key not in _STANDARD
    }
    trace_id = attributes.pop("trace_id", None)
    span_id = attributes.pop("span_id", None)
    if record.exc_info and record.exc_info[0] is not None:
        attributes["exception.type"] = record.exc_info[0].__name__
    raw: dict[str, Any] = {
        "time": round(record.created * 1_000_000) * 1_000,
        "level": record.levelno,
        "message": _message(record),
        "scope": record.name,
        "attributes": attributes,
    }
    if isinstance(trace_id, str):
        raw["trace_id"] = trace_id
    if isinstance(span_id, str):
        raw["span_id"] = span_id
    return json.dumps(raw, ensure_ascii=False, allow_nan=False)


class SentinelHandler(logging.Handler):
    """Write each record as one normalised JSON line to ``stream`` (default: standard error)."""

    def __init__(
        self,
        service_name: str,
        service_version: str,
        stream: IO[str] | None = None,
        level: int = logging.NOTSET,
    ) -> None:
        super().__init__(level)
        self._normaliser = Normaliser(service_name, service_version)  # ValueError if invalid
        self._stream = stream if stream is not None else sys.stderr

    def format(self, record: logging.LogRecord) -> str:
        return self._normaliser.line(raw_json(record), time.time_ns())

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
        # Anything at all: a logger is infallible by contract, and the record that failed may be
        # hostile. The fallback line carries nothing from the record. (A Rust panic cannot reach
        # here: the binding turns it into an ERROR line.)
        except Exception:  # noqa: BLE001
            line = _FALLBACK
        try:
            self._stream.write(line + "\n")
            self._stream.flush()
        except (OSError, ValueError):
            return  # a closed or broken stream: nothing useful can report it

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (stdlib name)
        """Never print the default traceback: it would quote the record's message and args."""
        del record
        try:
            self._stream.write(_FALLBACK + "\n")
        except (OSError, ValueError):
            return


def _level_from_env() -> int:
    name = os.environ.get(FILTER_ENV, "").strip().upper()
    level = logging.getLevelNamesMapping().get("WARNING" if name == "WARN" else name)
    return level if level is not None else logging.INFO


def configure(
    service_name: str,
    service_version: str,
    *,
    level: int | None = None,
    stream: IO[str] | None = None,
) -> SentinelHandler:
    """Send every log record in the process through the Sentinel normaliser.

    Replaces any handler this function installed before, so calling it twice is safe. The level is
    ``level`` if given, else ``SENTINEL_LOG`` (a level name), else ``INFO``.
    """
    handler = SentinelHandler(service_name, service_version, stream=stream)
    root = logging.getLogger()
    for old in [h for h in root.handlers if isinstance(h, SentinelHandler)]:
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(level if level is not None else _level_from_env())
    logging.captureWarnings(capture=True)
    return handler
