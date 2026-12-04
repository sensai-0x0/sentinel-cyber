"""The startup summary and the config hash (ADR 0015 §8).

`config_hash` is the SHA-256 of the summary in RFC 8785 form. Keys are ASCII and there are no
floats, so that form is compact sorted-key JSON with raw UTF-8, which is exactly
`json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
Secrets appear only as their source: env, file or unset.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Final

from pydantic import SecretStr

from sentinel_config._flag import FlagState
from sentinel_config._names import ENV_FLAG, STAGE_PREFIX, STAGES
from sentinel_config.registry import REGISTRY_VERSION, Flag, Status, Value

_FILE_NAME: Final = re.compile(r"[a-z0-9._-]{1,64}")


def canonical_json(summary: Mapping[str, Any]) -> str:
    return json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def config_hash(summary: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(summary).encode("utf-8")).hexdigest()


def file_hashes(config_files: Mapping[str, bytes]) -> dict[str, str]:
    """Each loaded config file's logical name and the SHA-256 of its raw bytes."""
    for name in config_files:
        if _FILE_NAME.fullmatch(name) is None:
            raise ValueError("a config file's logical name is ^[a-z0-9._-]+$, at most 64")
    return {name: hashlib.sha256(data).hexdigest() for name, data in config_files.items()}


def summary_value(state: FlagState | None) -> bool | int | str | list[str] | None:
    """§8: bool, int, a list sorted by code point, else the string as given; null on error."""
    if state is None or state.error:
        return None
    value: Value | SecretStr | None = state.effective
    if isinstance(value, SecretStr):
        return None  # never reached for a summary flag; secrets are never values here
    if isinstance(value, tuple):
        return sorted(value)
    return value


def build_summary(
    *,
    service: str,
    environment: str,
    environment_source: str,
    raw_block: bool,
    owned: tuple[Flag, ...],
    states: Mapping[str, FlagState],
    env_value: str | None,
    config_files: Mapping[str, bytes],
) -> dict[str, Any]:
    listed = [f for f in owned if f.status is not Status.DEPRECATED]
    flags: dict[str, Any] = {
        f.name: summary_value(states.get(f.name)) for f in listed if not f.secret
    }
    if ENV_FLAG in flags:
        flags[ENV_FLAG] = env_value
    secrets = {f.name: states[f.name].source for f in listed if f.secret and f.name in states}
    owned_names = {f.name for f in listed}
    stages = {
        s: summary_value(states.get(STAGE_PREFIX + s)) if STAGE_PREFIX + s in owned_names else None
        for s in STAGES
    }
    return {
        "environment": environment,
        "environment_source": environment_source,
        "files": file_hashes(config_files),
        "flags": flags,
        "registry_version": REGISTRY_VERSION,
        "secrets": secrets,
        "service": service,
        "snapshot": {"raw_block": raw_block},
        "stages": stages,
    }
