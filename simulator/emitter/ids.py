"""Deterministic UDM identifiers (ADR 0003). Byte-for-byte port of scripts/synthetic/udm_ids.py.

tests/test_ids.py loads the reference module and asserts parity, so the emitter, the pipeline
and the harness always agree on IDs without coordination.
"""

from __future__ import annotations

import uuid

NAMESPACE = uuid.UUID("3319c3fd-aef2-48eb-aabd-2815186ad8d4")
_LOWER_KEY_TYPES = frozenset({"host", "domain", "email_address", "user", "url", "file"})


def _id(prefix: str, name: str) -> str:
    return f"{prefix}--{uuid.uuid5(NAMESPACE, name)}"


def normalise_key(entity_type: str, key: str) -> str:
    """Normalise a natural key so the same thing always gets the same ID."""
    if entity_type in _LOWER_KEY_TYPES:
        return key.strip().lower()
    return key.strip()


def entity_id(entity_type: str, key: str) -> str:
    return _id("ent", f"entity:{entity_type}:{normalise_key(entity_type, key)}")


def log_id(index: str, document_id: str) -> str:
    return _id("log", f"log:{index}/{document_id}")


def event_id_from_log(log: str) -> str:
    return _id("evt", f"event:{log}")


def scenario_id(name: str) -> str:
    return _id("scn", f"scenario:{name}")


def trace_id(seed: str) -> str:
    """Deterministic 32-hex W3C trace-id."""
    return uuid.uuid5(NAMESPACE, f"trace:{seed}").hex


def span_id(seed: str) -> str:
    """Deterministic 16-hex W3C parent-id."""
    return uuid.uuid5(NAMESPACE, f"span:{seed}").hex[:16]


def stable_uuid(*parts: str) -> str:
    """A deterministic UUID for source-native identifiers (correlation IDs, audit record IDs)."""
    return str(uuid.uuid5(NAMESPACE, "native:" + ":".join(parts)))
