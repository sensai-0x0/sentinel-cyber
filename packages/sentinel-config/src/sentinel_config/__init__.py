"""Sentinel's production profile and flag registry for Python services (ADR 0015).

One environment switch, one registry, secrets from files. A service builds a `Snapshot` (at
startup, `snapshot_from_process`), evaluates it with `evaluate(service, snapshot, opener)` and
refuses to start (exit 78) on any error finding; its settings are a `SentinelSettings` subclass
built with `build_settings`. No finding, line, repr, error or summary ever holds a value.

This package and `crates/sentinel-config` are the only readers of the process environment.
"""

from __future__ import annotations

from sentinel_config._names import ENV_FLAG
from sentinel_config.evaluate import Evaluation, evaluate
from sentinel_config.files import (
    FileKind,
    FileOpener,
    FileStat,
    MemoryFile,
    MemoryOpener,
    OpenedFile,
    OsOpener,
    Owner,
    PathCheck,
)
from sentinel_config.findings import EXIT_CONFIG, EXIT_OK, Code, Finding, Level
from sentinel_config.settings import (
    ConfigError,
    SentinelSettings,
    SettingsValueError,
    SnapshotSettingsSource,
    build_settings,
)
from sentinel_config.snapshot import Snapshot, snapshot_from_process

__all__ = [
    "ENV_FLAG",
    "EXIT_CONFIG",
    "EXIT_OK",
    "Code",
    "ConfigError",
    "Evaluation",
    "FileKind",
    "FileOpener",
    "FileStat",
    "Finding",
    "Level",
    "MemoryFile",
    "MemoryOpener",
    "OpenedFile",
    "OsOpener",
    "Owner",
    "PathCheck",
    "SentinelSettings",
    "SettingsValueError",
    "Snapshot",
    "SnapshotSettingsSource",
    "build_settings",
    "evaluate",
    "snapshot_from_process",
]
