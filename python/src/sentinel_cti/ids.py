"""Deterministic UDM identifiers (ADR 0003, plan 0001 "IDs").

Behaviour is identical to ``scripts/synthetic/udm_ids.py`` and the Rust ``sentinel-core`` ids
module: ``<prefix>--<uuid5(SENTINEL_NAMESPACE, name)>``. ``tests/test_ids.py`` checks parity with
the script and with the IDs baked into the examples and reference scenario.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Final

NAMESPACE: Final = uuid.UUID("3319c3fd-aef2-48eb-aabd-2815186ad8d4")

_LOWER_CASED_TYPES: Final = frozenset({"host", "domain", "email_address", "user", "url", "file"})


def _id(prefix: str, name: str) -> str:
    return f"{prefix}--{uuid.uuid5(NAMESPACE, name)}"


def normalise_key(entity_type: str, key: str) -> str:
    """Normalise a natural key so the same thing always gets the same ID.

    Case-insensitive types (and file hashes/paths) are lower-cased; every key is stripped.
    ``entity_type`` accepts plain strings and :class:`sentinel_cti.udm.EntityType` alike.
    """
    if entity_type in _LOWER_CASED_TYPES:
        return key.strip().lower()
    return key.strip()


def entity_id(entity_type: str, key: str) -> str:
    return _id("ent", f"entity:{entity_type}:{normalise_key(entity_type, key)}")


def log_id(index: str, document_id: str) -> str:
    return _id("log", f"log:{index}/{document_id}")


def event_id_from_log(log: str) -> str:
    return _id("evt", f"event:{log}")


def event_id_native(source: str, native_id: str) -> str:
    """For internal events that have no raw log."""
    return _id("evt", f"event:{source}/{native_id}")


def finding_id(fingerprint_id: str, version: int, event_ids: Iterable[str]) -> str:
    return _id("fnd", f"finding:{fingerprint_id}@{version}:{','.join(sorted(event_ids))}")


def incident_id(seed_finding_id: str) -> str:
    return _id("inc", f"incident:{seed_finding_id}")


def indicator_id(observable_type: str, value: str) -> str:
    return _id("ind", f"indicator:{observable_type}:{normalise_key(observable_type, value)}")


def scenario_id(name: str) -> str:
    return _id("scn", f"scenario:{name}")


def analysis_id(incident: str, analyst: str, seq: int) -> str:
    return _id("ana", f"analysis:{incident}:{analyst}:{seq}")
