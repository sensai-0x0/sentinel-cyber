"""The OCSF observable type of each entity type, read from the contract file (ADR 0012 §5).

    from observable_types import OBSERVABLE, observable_kind

schemas/udm/v2/entity-observable-types.json is the one table. The generators read it here instead of
keeping a copy; sentinel_core::udm::OBSERVABLE_TYPES and sentinel_udm mirror it and are tested
against it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FILE = (
    Path(__file__).resolve().parents[2] / "schemas" / "udm" / "v2" / "entity-observable-types.json"
)

_ROWS: dict[str, dict[str, Any]] = json.loads(FILE.read_text(encoding="utf-8"))["entity_types"]

# entity type -> (observable type_id, OCSF caption). An entity type absent here has none yet.
OBSERVABLE: dict[str, tuple[int, str]] = {
    kind: (int(row["type_id"]), str(row["caption"])) for kind, row in _ROWS.items()
}


def observable_kind(name: str, type_id: int) -> str | None:
    """The entity type an observable (`name`, `type_id`) stands for (ADR 0012 §4).

    The entity types with that type_id; if exactly one, it (the name is not read); if several,
    the one whose `names` contain `name`; otherwise None.
    """
    if isinstance(type_id, bool):  # True == 1 in Python; Rust's i64 cannot hold a bool
        return None
    kinds = [kind for kind, (tid, _) in OBSERVABLE.items() if tid == type_id]
    if len(kinds) == 1:
        return kinds[0]
    for kind in kinds:
        if name in _ROWS[kind].get("names", []):
            return kind
    return None


def observable(name: str, kind: str, value: str) -> dict[str, Any]:
    """An OCSF observable named `name` for an entity of type `kind`; refuses a name that does not
    derive `kind`, so a generator cannot write an observable that no entity resolves."""
    type_id, caption = OBSERVABLE[kind]
    if observable_kind(name, type_id) != kind:
        raise ValueError(f"observable {name!r} (type_id {type_id}) does not derive {kind!r}")
    return {"name": name, "type_id": type_id, "type": caption, "value": value}
