"""Deterministic UDM identifiers (ADR 0003). Stdlib only; import it from your own generators.

    from udm_ids import entity_id, log_id, event_id
    entity_id("host", "dc01.corp.example")  # -> "ent--<uuid5>"

The same inputs always give the same ID, in Python and in Rust, so synthetic data, the pipeline
and the harness agree without coordination.
"""

from __future__ import annotations

import uuid

NAMESPACE = uuid.UUID("3319c3fd-aef2-48eb-aabd-2815186ad8d4")


def _id(prefix: str, name: str) -> str:
    return f"{prefix}--{uuid.uuid5(NAMESPACE, name)}"


def normalise_key(entity_type: str, key: str) -> str:
    """Normalise a natural key so the same thing always gets the same ID."""
    if entity_type in {"host", "domain", "email_address", "user", "url"}:
        return key.strip().lower()
    if entity_type == "file":
        return key.strip().lower()  # sha256 hex, or a lower-cased path when no hash is known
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


def finding_id(fingerprint_id: str, version: int, event_ids: list[str]) -> str:
    return _id("fnd", f"finding:{fingerprint_id}@{version}:{','.join(sorted(event_ids))}")


def incident_id(seed_finding_id: str) -> str:
    return _id("inc", f"incident:{seed_finding_id}")


def indicator_id(observable_type: str, value: str) -> str:
    return _id("ind", f"indicator:{observable_type}:{normalise_key(observable_type, value)}")


def scenario_id(name: str) -> str:
    return _id("scn", f"scenario:{name}")


def analysis_id(incident: str, analyst: str, seq: int) -> str:
    return _id("ana", f"analysis:{incident}:{analyst}:{seq}")


def stix_indicator_id(observable_type: str, value: str) -> str:
    """UDM v2: intel is STIX 2.1, so indicator IDs use the STIX form indicator--<uuid5>."""
    return f"indicator--{uuid.uuid5(NAMESPACE, f'indicator:{observable_type}:{normalise_key(observable_type, value)}')}"


def trace_id(seed: str) -> str:
    """Deterministic 32-hex W3C trace-id for synthetic data."""
    return uuid.uuid5(NAMESPACE, f"trace:{seed}").hex


def span_id(seed: str) -> str:
    """Deterministic 16-hex W3C parent-id (span id) for synthetic data."""
    return uuid.uuid5(NAMESPACE, f"span:{seed}").hex[:16]
