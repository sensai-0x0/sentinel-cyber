"""Read the agent network's configuration and prompts from disk.

Defaults are the repository's ``analysis/config``; the CLI's ``--config`` and ``--prompts`` move
them for an installed image (paths are arguments, not environment variables).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

import yaml

from sentinel_analysis.config import AgentsConfig, ConfigError, parse_config

REPO: Final = Path(__file__).resolve().parents[4]
REPO_CONFIG: Final = REPO / "analysis" / "config" / "agents.yaml"
REPO_PROMPTS: Final = REPO / "analysis" / "config" / "prompts"


def load_config(path: Path | None = None) -> AgentsConfig:
    path = path or REPO_CONFIG
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path.name}: cannot read ({type(exc).__name__})") from None
    return parse_config(raw, source=path.name)


def load_prompts(config: AgentsConfig, directory: Path | None = None) -> dict[str, str]:
    """Each configured analyst's prompt body (``<name>.md``). A missing prompt fails fast."""
    directory = directory or REPO_PROMPTS
    prompts: dict[str, str] = {}
    for name in config.analysts:
        path = directory / f"{name}.md"
        try:
            prompts[name] = path.read_text(encoding="utf-8").strip()
        except OSError:
            raise ConfigError(f"no prompt for analyst {name} ({path.name})") from None
    return prompts
