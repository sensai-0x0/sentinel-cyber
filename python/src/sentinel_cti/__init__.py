"""Sentinel → OpenCTI publisher. Consumes UDM ``WireIncident`` messages (ADR 0003)."""

from sentinel_cti.admission import Admitted, FailureClass, RejectCode, Rejected, admit
from sentinel_cti.integrity import Violation, ViolationCode, check_integrity, check_wire
from sentinel_cti.udm import (
    UDM_VERSION,
    AnalysisNote,
    Entity,
    Event,
    Finding,
    Incident,
    Indicator,
    LogEvent,
    Origin,
    Scenario,
    Severity,
    Tlp,
)

__all__ = [
    "UDM_VERSION",
    "Admitted",
    "AnalysisNote",
    "Entity",
    "Event",
    "FailureClass",
    "Finding",
    "Incident",
    "Indicator",
    "LogEvent",
    "Origin",
    "RejectCode",
    "Rejected",
    "Scenario",
    "Severity",
    "Tlp",
    "Violation",
    "ViolationCode",
    "admit",
    "check_integrity",
    "check_wire",
]
