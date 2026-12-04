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
import re
import sys
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import IO, Any, Final

from sentinel_log._native import (
    MAX_ATTRIBUTES,
    MAX_BODY_CHARS,
    MAX_INPUT_BYTES,
    MAX_KEY_LEN,
    MAX_SCOPE_LEN,
    MAX_VALUE_CHARS,
    SECRET_SCAN_SLACK,
    Normaliser,
)

#: The environment variable holding the level name (``debug``, ``info``, ``warning``, ``error``).
FILTER_ENV: Final = "SENTINEL_LOG"

# Attributes every LogRecord has; anything else on a record came from ``extra``.
_STANDARD: Final = frozenset(vars(logging.LogRecord("", logging.INFO, "", 0, "", (), None))) | {
    "message",
    "asctime",
}
_I64: Final = 2**63
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
# The keys the normaliser accepts (its `valid_key`): lowercase dotted words. Any other key is only
# counted, so no key costs more than its length once JSON-escaped (re-review L-5).
_KEY: Final = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
# Text is sent up to its limit plus the slack the normaliser's credential scan reads past the cut
# (so it sees, and flags, the cut, and finds a credential the cut would halve).
_MESSAGE_CHARS: Final = MAX_BODY_CHARS + SECRET_SCAN_SLACK
_VALUE_CHARS: Final = MAX_VALUE_CHARS + SECRET_SCAN_SLACK
# On the second attempt, string values longer than this once JSON-escaped are withheld. With the
# other caps (1536-character message, 128-character scope, 32 keys of at most 64 lowercase letters,
# digits, `_` and `.`, 33-character trace ids) the input then stays under MAX_INPUT_BYTES whatever
# the text, at 12 bytes per escaped character at most: 18 432 + 1 536 + 32 * (68 + 1 024) + 2 * 400
# < 65 536.
_WITHHELD_ABOVE: Final = 1024
# The raw record behind the fallback line: no part of the failed record.
_FAILED: Final = (
    '{"level":40,"message":"log handler failed (record withheld)","scope":"sentinel_log"}'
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


class _Raw:
    """Builds the JSON ``RawLog`` for one record within the normaliser's input cap.

    Text is cut to the normaliser's limit plus its scan slack (so it sees, and flags, the cut) and
    lone surrogates (``surrogateescape`` file names) become U+FFFD, so the JSON is always valid
    UTF-8. Keys that are not short ASCII ``str`` and keys past the attribute cap are dropped and
    counted. ``withhold`` is the second attempt for the rare record still over the cap (only
    escaped astral text can be): string values whose escaped form is long are withheld.
    """

    def __init__(self, record: logging.LogRecord, *, withhold: bool) -> None:
        self.record = record
        self.withhold = withhold
        self.dropped = 0
        self.truncated = False

    def text(self, text: object, limit: int) -> str:
        # A hand-built record can hold anything (makeLogRecord leaves ``name`` as None); a str
        # subclass may override slicing.
        text = str.__str__(text) if isinstance(text, str) else f"<{type(text).__name__}>"
        if len(text) > limit:
            text = text[:limit]
            self.truncated = True
        return _SURROGATE.sub("\ufffd", text)

    def value(self, value: object) -> object:
        value = _value(value)
        if not isinstance(value, str):
            return value
        text = self.text(value, _VALUE_CHARS)
        if self.withhold and len(json.dumps(text)) > _WITHHELD_ABOVE:
            self.truncated = True
            return "<str withheld>"
        return text

    def build(self) -> str:
        record = self.record
        exc_type = record.exc_info[0] if record.exc_info else None
        room = MAX_ATTRIBUTES - (exc_type is not None)
        attributes: dict[str, object] = {}
        trace: dict[str, str] = {}
        for key, value in vars(record).items():
            if key in _STANDARD:
                continue
            if key in {"trace_id", "span_id"}:
                if isinstance(value, str):
                    trace[key] = self.text(value, 33)  # 32 hex digits; longer stays invalid
                continue
            if not (
                isinstance(key, str)
                and len(key) <= MAX_KEY_LEN
                and _KEY.fullmatch(str.__str__(key))
            ):
                self.dropped += 1
                continue
            if len(attributes) == room:
                self.dropped += 1
                continue
            attributes[str.__str__(key)] = self.value(value)
        if exc_type is not None:
            attributes["exception.type"] = self.value(exc_type.__name__)
        # ``level`` first: if the input is ever unreadable, the normaliser still recovers it.
        raw: dict[str, Any] = {
            "level": _level(record.levelno),
            "time": round(record.created * 1_000_000) * 1_000,
            "message": self.text(_message(record), _MESSAGE_CHARS),
            "scope": self.text(record.name, MAX_SCOPE_LEN),
            "attributes": attributes,
            **trace,
        }
        if self.dropped:
            raw["dropped_attributes"] = self.dropped
        if self.truncated:
            raw["truncated"] = True
        # ASCII-only JSON: whatever the text held, the normaliser receives valid UTF-8.
        return json.dumps(raw, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def _level(levelno: object) -> object:
    """The level number, clamped to 64 bits (the normaliser maps any number at or above 50 to
    FATAL and below 0 to TRACE). A level that is not a number is sent as its type name."""
    if isinstance(levelno, int) and not isinstance(levelno, bool):
        return max(-_I64, min(int.__int__(levelno), _I64 - 1))
    return f"<{type(levelno).__name__}>"


def raw_json(record: logging.LogRecord) -> str:
    """The record as the JSON ``RawLog`` the Rust normaliser reads, never over its input cap."""
    line = _Raw(record, withhold=False).build()
    if len(line) > MAX_INPUT_BYTES:
        line = _Raw(record, withhold=True).build()
    return line


def _static_fallback(service_name: str, service_version: str) -> str:
    """A schema-valid ERROR line built without the normaliser, for when even it cannot run."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return json.dumps(
        {
            "log_version": 1,
            "timestamp": now,
            "observed_timestamp": now,
            "severity_number": 17,
            "severity_text": "ERROR",
            "body": "log handler failed (record withheld)",
            "scope": "sentinel_log",
            "resource": {"service.name": service_name, "service.version": service_version},
            "attributes": {"sentinel.log.input_invalid": True},
        },
        ensure_ascii=True,
        separators=(",", ":"),
    )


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
        # The line written when a record fails, built now by the normaliser itself so it is
        # schema-valid; a hand-built line only if even that fails.
        try:
            self._fallback = self._normaliser.line(_FAILED, time.time_ns())
        except Exception:  # noqa: BLE001 (any failure: the handler must still be constructible)
            self._fallback = _static_fallback(service_name, service_version)

    def format(self, record: logging.LogRecord) -> str:
        return self._normaliser.line(raw_json(record), time.time_ns())

    def _fallback_line(self) -> str:
        """The fallback with the current time; the one built at start-up if that fails too."""
        try:
            return self._normaliser.line(_FAILED, time.time_ns())
        except Exception:  # noqa: BLE001 (any failure: the prebuilt line needs nothing)
            return self._fallback

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
        # Anything at all: a logger is infallible by contract, and the record that failed may be
        # hostile. The fallback line carries nothing from the record. (A Rust panic cannot reach
        # here: the binding turns it into an ERROR line.)
        except Exception:  # noqa: BLE001
            line = self._fallback_line()
        try:
            self._stream.write(line + "\n")
            self._stream.flush()
        except (OSError, ValueError):
            return  # a closed or broken stream: nothing useful can report it

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (stdlib name)
        """Never print the default traceback: it would quote the record's message and args."""
        del record
        try:
            self._stream.write(self._fallback_line() + "\n")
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
    capture_warnings: bool = False,
) -> SentinelHandler:
    """Send every log record in the process through the Sentinel normaliser.

    Replaces any handler this function installed before, so calling it twice is safe. The level is
    ``level`` if given, else ``SENTINEL_LOG`` (a level name), else ``INFO``.

    ``capture_warnings`` (off by default) routes ``warnings`` through logging. It is opt-in because
    a warning's text quotes the source line that raised it, and in code that handles events that
    line can hold event content; the normaliser would still sanitise and redact it.
    """
    handler = SentinelHandler(service_name, service_version, stream=stream)
    root = logging.getLogger()
    for old in [h for h in root.handlers if isinstance(h, SentinelHandler)]:
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(level if level is not None else _level_from_env())
    if capture_warnings:
        logging.captureWarnings(capture=True)
    return handler
