"""Contract checks against ``schemas/udm`` (the source of truth), not the Python mirror.

The harness validates what the system under test produced with the JSON Schema itself, so a bug
shared by the code and its own models cannot hide (AML.M0038, contract adherence).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from jsonschema import Draft202012Validator

SCHEMA_PATH: Final = Path("schemas") / "udm" / "v2" / "udm.schema.json"
MAX_REPORTED: Final = 5
_PLAIN: Final = re.compile(r"^[a-z_]{1,32}$")


@dataclass(frozen=True)
class Contract:
    """Validators for named ``$defs`` of the canonical model schema."""

    schema: dict[str, Any]
    _validators: dict[str, Draft202012Validator] = field(default_factory=dict, compare=False)

    @classmethod
    def load(cls, repo: Path) -> Contract:
        schema: dict[str, Any] = json.loads((repo / SCHEMA_PATH).read_text(encoding="utf-8"))
        if "$defs" not in schema:
            raise ValueError(f"{SCHEMA_PATH} has no $defs")
        return cls(schema=schema)

    def _validator(self, definition: str) -> Draft202012Validator:
        cached = self._validators.get(definition)
        if cached is not None:
            return cached
        if definition not in self.schema["$defs"]:
            raise KeyError(f"schema has no definition {definition!r}")
        root = {**self.schema, "$ref": f"#/$defs/{definition}"}
        validator = Draft202012Validator(root, format_checker=Draft202012Validator.FORMAT_CHECKER)
        self._validators[definition] = validator
        return validator

    def errors(self, definition: str, instance: object) -> list[str]:
        """Schema errors for ``instance`` as ``definition``: location and keyword, never values.

        Values are left out because they are attacker-controlled text.
        """
        found = sorted(
            self._validator(definition).iter_errors(instance), key=lambda e: list(e.absolute_path)
        )
        return [f"{_path(e.absolute_path)}: {e.validator}" for e in found[:MAX_REPORTED]]


def _path(parts: Iterable[object]) -> str:
    """A JSON path with indices and plain property names only; other keys become ``<key>``.

    Free-form objects (hunt queries, attributes) have attacker-chosen keys.
    """
    return "/" + "/".join(
        str(p) if isinstance(p, int) or (isinstance(p, str) and _PLAIN.match(p)) else "<key>"
        for p in parts
    )
