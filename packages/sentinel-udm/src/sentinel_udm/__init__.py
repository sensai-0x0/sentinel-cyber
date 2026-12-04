"""Python mirror of Sentinel's canonical model v2 (ADR 0006).

OCSF 1.10.0 records, STIX 2.1 intel, CloudEvents 1.0 envelopes.

Source of truth: ``schemas/udm/v2/udm.schema.json``. Rust mirror: ``crates/sentinel-core``.
Models, deterministic IDs and pure checks only: no I/O, no network clients.
"""

from __future__ import annotations

from sentinel_udm.cloudevents import IncidentMessage, RawRecord
from sentinel_udm.detection_loop import DetectionLoop
from sentinel_udm.integrity import Violation, ViolationCode, check_integrity, check_wire
from sentinel_udm.model import (
    OBSERVABLE_TYPES,
    AnalysisNote,
    Analyst,
    Claim,
    Entity,
    ExpectedIncident,
    HuntQuery,
    IncidentBundle,
    ObservableTypeRow,
    Producer,
    Scenario,
    TechniqueStep,
    entity_type_of_observable,
    observable_type,
)
from sentinel_udm.ocsf import (
    ApiActivity,
    Authentication,
    DatastoreActivity,
    DetectionFinding,
    DnsActivity,
    Event,
    FileActivity,
    FileHostingActivity,
    HttpActivity,
    IncidentFinding,
    NetworkActivity,
    ProcessActivity,
    SmbActivity,
    WindowsServiceActivity,
)
from sentinel_udm.primitives import OCSF_VERSION, UDM_VERSION, Origin, SeverityId, Tlp, dump, dumps
from sentinel_udm.stix import Indicator

__all__ = [
    "OBSERVABLE_TYPES",
    "OCSF_VERSION",
    "UDM_VERSION",
    "AnalysisNote",
    "Analyst",
    "ApiActivity",
    "Authentication",
    "Claim",
    "DatastoreActivity",
    "DetectionFinding",
    "DetectionLoop",
    "DnsActivity",
    "Entity",
    "Event",
    "ExpectedIncident",
    "FileActivity",
    "FileHostingActivity",
    "HttpActivity",
    "HuntQuery",
    "IncidentBundle",
    "IncidentFinding",
    "IncidentMessage",
    "Indicator",
    "NetworkActivity",
    "ObservableTypeRow",
    "Origin",
    "ProcessActivity",
    "Producer",
    "RawRecord",
    "Scenario",
    "SeverityId",
    "SmbActivity",
    "TechniqueStep",
    "Tlp",
    "Violation",
    "ViolationCode",
    "WindowsServiceActivity",
    "check_integrity",
    "check_wire",
    "dump",
    "dumps",
    "entity_type_of_observable",
    "observable_type",
]
