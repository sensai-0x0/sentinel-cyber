"""Where the repository is: the harness reads schemas and cases from it, never from the SUT."""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import Final

_MARKER: Final = Path("schemas") / "udm" / "v2" / "udm.schema.json"


@cache
def repo_root() -> Path:
    """The repository root above this file (the one holding the canonical model schema)."""
    for parent in Path(__file__).resolve().parents:
        if (parent / _MARKER).is_file():
            return parent
    raise FileNotFoundError(f"no {_MARKER} above {__file__}; run from a Sentinel checkout")
