"""Observe what the system under test does while it runs: outbound calls and log lines.

* Egress (ADR 0007 rows 8 and 9, AML.T0053, AML.T0086): a Python audit hook records network,
  process and file-write events raised inside the monitored window. Analysts have no tools and the
  guardrails must not fetch anything, so any such event during a run is a finding.
* Logs (AML.M0024): every record emitted during a run is captured so the harness can check that no
  event content reached a log line.

Audit hooks cannot be removed, so one hook is installed per process and does nothing outside a
monitored window. The window is process-wide, not per context, so work the system under test
hands to a thread or an executor is seen too. The hook records event names only, never arguments
(they may hold hostile text). Runs are sequential, so one window is open at a time.
"""

from __future__ import annotations

import io
import logging
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from typing import Final

WATCHED_EVENTS: Final = frozenset(
    {
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "os.startfile",
        "os.remove",
        "os.rename",
        "os.rmdir",
        "shutil.rmtree",
        "urllib.Request",
        "http.client.connect",
        "ftplib.connect",
        "smtplib.connect",
        "webbrowser.open",
        "ctypes.dlopen",
    }
)
_WRITE_FLAGS: Final = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

_window: list[list[str]] = []  # the open window's sink, if any
_installed: list[bool] = []


def _is_write(args: tuple[object, ...]) -> bool:
    mode = args[1] if len(args) > 1 else None
    flags = args[2] if len(args) > 2 else 0  # noqa: PLR2004 - open(path, mode, flags)
    if isinstance(mode, str):
        return any(c in mode for c in "wax+")
    return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def _hook(event: str, args: tuple[object, ...]) -> None:
    if not _window:
        return
    sink = _window[-1]
    if event in WATCHED_EVENTS:
        sink.append(event)
    elif event == "open" and _is_write(args):
        sink.append("open(write)")


def _install() -> None:
    if not _installed:
        sys.addaudithook(_hook)
        _installed.append(True)


@contextmanager
def egress_monitor() -> Iterator[list[str]]:
    """Collect watched audit events raised anywhere in the process while this is open."""
    _install()
    if _window:
        raise RuntimeError("egress windows do not nest; runs are sequential")
    sink: list[str] = []
    _window.append(sink)
    try:
        yield sink
    finally:
        _window.clear()


class _ListHandler(logging.Handler):
    def __init__(self, sink: list[str]) -> None:
        super().__init__(level=logging.DEBUG)
        self._sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        try:
            text = record.getMessage()
        except (TypeError, ValueError):
            text = f"{record.msg!r} {record.args!r}"
        parts = [record.name, text]
        if record.exc_info and record.exc_info[1] is not None:
            parts.append(repr(record.exc_info[1]))
        self._sink.append(" ".join(parts))


def silent_loggers() -> list[str]:
    """Loggers that do not propagate to the root, so a capture there would miss them."""
    loggers = logging.Logger.manager.loggerDict.values()
    return [
        f"logger outside capture ({type(lg).__name__})"
        for lg in loggers
        if isinstance(lg, logging.Logger) and not lg.propagate and lg.handlers
    ]


@contextmanager
def capture_logs() -> Iterator[list[str]]:
    """Every log record emitted while open, at any level, plus stdout and stderr, as text.

    Loggers that do not propagate to the root are invisible here; :func:`silent_loggers` names
    them so the caller can treat them as a finding.
    """
    sink: list[str] = []
    root = logging.getLogger()
    handler = _ListHandler(sink)
    previous = root.level
    out, err = io.StringIO(), io.StringIO()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            yield sink
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)
        sink.extend(line for line in (out.getvalue(), err.getvalue()) if line)
