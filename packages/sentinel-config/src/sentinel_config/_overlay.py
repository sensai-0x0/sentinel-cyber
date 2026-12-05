"""Registry overlays, for tests only (ADR 0015 Amendment 1 A1.7).

The parity vectors may add entries (`registry_extra`) to pin behaviour no real entry exercises
yet. This private module is the only way in; the public `evaluate` has no overlay parameter, so
a service always evaluates the embedded registry. Nothing in the package imports this module.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from sentinel_config import registry as _registry
from sentinel_config.evaluate import Evaluation, evaluate_registry
from sentinel_config.files import FileOpener
from sentinel_config.snapshot import Snapshot


def evaluate_with_extra(
    service: str,
    snapshot: Snapshot,
    opener: FileOpener,
    *,
    registry_extra: Iterable[Mapping[str, Any]],
    requests: Iterable[str] = (),
    config_files: Mapping[str, bytes] | None = None,
) -> Evaluation:
    """Evaluate against the embedded registry plus `registry_extra` (test-only)."""
    extra = tuple(_registry.parse_flag(entry) for entry in registry_extra)
    overlaid = _registry.embedded().with_flags(extra)
    return evaluate_registry(
        overlaid,
        service,
        snapshot,
        opener,
        requests=tuple(requests),
        config_files=config_files or {},
    )
