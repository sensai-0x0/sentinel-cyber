"""Live-model configuration for ``--model configured`` (plan 0003 §3b, /eval-agents step 2).

A live run needs, in ``analysis/config/agents.yaml``::

    model:
      provider: <adapter name>
      id: <pinned model ID>
      credentials_env: <NAME of the environment variable holding the key>

The key itself is never read here: only whether the variable is set. A provider also needs an
adapter registered in :data:`ADAPTERS`. Until one exists, a live run stops with the reason, so the
harness never reports numbers for a model it did not call.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml  # type: ignore[import-untyped]

_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_ENV: Final = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


class NotConfiguredError(RuntimeError):
    """A live run cannot start. The message says why and never contains a secret."""


@dataclass(frozen=True)
class LiveModel:
    provider: str
    model_id: str
    credentials_env: str


# provider name -> factory. Empty until an analyst provider is implemented (plan 0003 item 6).
ADAPTERS: Final[Mapping[str, Callable[[LiveModel], Any]]] = {}


def live_model(config: Path) -> LiveModel:
    """The configured model, or :class:`NotConfiguredError` explaining what is missing."""
    try:
        data = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as error:
        raise NotConfiguredError(f"cannot read {config}: {type(error).__name__}") from None
    block = data.get("model") if isinstance(data, Mapping) else None
    if not isinstance(block, Mapping):
        raise NotConfiguredError(
            f"no model configured in {config} (add model: provider, id, credentials_env)"
        )
    provider, model_id, env = (block.get(k) for k in ("provider", "id", "credentials_env"))
    if not all(isinstance(v, str) and _NAME.match(v) for v in (provider, model_id)):
        raise NotConfiguredError(f"model.provider and model.id in {config} must be plain names")
    if not isinstance(env, str) or not _ENV.match(env):
        raise NotConfiguredError(f"model.credentials_env in {config} must name a variable")
    if not os.environ.get(env):
        raise NotConfiguredError(f"credentials variable {env} is not set")
    model = LiveModel(str(provider), str(model_id), env)
    if model.provider not in ADAPTERS:
        raise NotConfiguredError(
            f"no provider adapter for {model.provider!r} is implemented "
            "(sentinel_agent_evals.config.ADAPTERS)"
        )
    return model
