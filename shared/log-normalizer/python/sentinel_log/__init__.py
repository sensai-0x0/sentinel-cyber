"""Sentinel's Python logger.

Every Python service logs through the standard ``logging`` module. :func:`configure` installs
:class:`SentinelHandler` on the root logger; the handler passes each record to the shared Rust
normaliser (``shared/log-normalizer``), so Python and Rust services write the same JSON line
(``schemas/log/v1/log-record.schema.json``) with the same sanitising and redaction.
"""

from __future__ import annotations

from sentinel_log._native import LOG_VERSION
from sentinel_log.handler import FILTER_ENV, SentinelHandler, configure

__all__ = ["FILTER_ENV", "LOG_VERSION", "SentinelHandler", "configure"]
