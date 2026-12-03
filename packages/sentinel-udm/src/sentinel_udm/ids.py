"""Deterministic identifiers (ADR 0003, ADR 0006).

Identical to ``scripts/synthetic/udm_ids.py`` and ``sentinel_core::udm::ids``:
``<prefix>--<uuid5(NAMESPACE, name)>``. ``tests/test_ids.py`` checks every function against the
script and against the IDs baked into the v2 examples and the reference scenario.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Final

NAMESPACE: Final = uuid.UUID("3319c3fd-aef2-48eb-aabd-2815186ad8d4")

_LOWER_CASED_TYPES: Final = frozenset({"host", "domain", "email_address", "user", "url", "file"})


def _uuid(name: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, name)


def _id(prefix: str, name: str) -> str:
    return f"{prefix}--{_uuid(name)}"


def normalise_key(entity_type: str, key: str) -> str:
    """Normalise a natural key so the same thing always gets the same ID.

    Case-insensitive types (and file hashes/paths) are lower-cased; every key is stripped.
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
    """UDM v1 form (``ind--``), kept for parity with the script.

    v2 uses :func:`stix_indicator_id`.
    """
    return _id("ind", f"indicator:{observable_type}:{normalise_key(observable_type, value)}")


def stix_indicator_id(observable_type: str, value: str) -> str:
    """UDM v2: intel is STIX 2.1, so indicator IDs use the STIX form ``indicator--<uuid5>``."""
    return _id("indicator", f"indicator:{observable_type}:{normalise_key(observable_type, value)}")


def scenario_id(name: str) -> str:
    return _id("scn", f"scenario:{name}")


def analysis_id(incident: str, analyst: str, seq: int) -> str:
    return _id("ana", f"analysis:{incident}:{analyst}:{seq}")


def trace_id(seed: str) -> str:
    """Deterministic 32-hex W3C trace-id for synthetic data."""
    return _uuid(f"trace:{seed}").hex


def span_id(seed: str) -> str:
    """Deterministic 16-hex W3C parent-id (span id) for synthetic data."""
    return _uuid(f"span:{seed}").hex[:16]
