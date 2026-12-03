"""Find the canonical type of a JSON object, per the dispatch rule in ``udm.schema.json``.

* has ``specversion`` → ``RawRecord`` or ``IncidentMessage`` (by ``type``; any other envelope
  type is an error)
* has ``class_uid`` → ``ocsf.DetectionFinding`` (2004), ``ocsf.IncidentFinding`` (2005),
  else ``ocsf.Event``
* ``type`` = ``indicator`` → ``stix.Indicator``
* has ``incident`` and ``udm_version`` → ``IncidentBundle``
* ID prefix ``ent--`` → ``Entity``, ``ana--`` → ``AnalysisNote``, ``scn--`` → ``Scenario``
"""

from __future__ import annotations

from typing import Final

from pydantic import BaseModel, TypeAdapter

from sentinel_udm import bus
from sentinel_udm.cloudevents import IncidentMessage, RawRecord
from sentinel_udm.model import AnalysisNote, Entity, IncidentBundle, Scenario
from sentinel_udm.ocsf import DetectionFinding, Event, IncidentFinding
from sentinel_udm.primitives import JsonObject
from sentinel_udm.stix import Indicator

_EVENT: Final[TypeAdapter[Event]] = TypeAdapter(Event)
_DETECTION_FINDING: Final = 2004
_INCIDENT_FINDING: Final = 2005
_RAW_TYPE_PREFIX: Final = f"{bus.CE_TYPE_PREFIX}.raw."

_BY_NAME: Final[dict[str, type[BaseModel]]] = {
    "RawRecord": RawRecord,
    "IncidentMessage": IncidentMessage,
    "ocsf.DetectionFinding": DetectionFinding,
    "ocsf.IncidentFinding": IncidentFinding,
    "stix.Indicator": Indicator,
    "IncidentBundle": IncidentBundle,
    "Entity": Entity,
    "AnalysisNote": AnalysisNote,
    "Scenario": Scenario,
}


class UnknownTypeError(ValueError):
    """The object matches no dispatch rule."""


_FINDINGS_BY_CLASS: Final = {
    _DETECTION_FINDING: "ocsf.DetectionFinding",
    _INCIDENT_FINDING: "ocsf.IncidentFinding",
}
_INCIDENT_TYPES: Final = frozenset({bus.CE_TYPE_INCIDENT_CORRELATED, bus.CE_TYPE_INCIDENT_ANALYSED})
_BY_ID_PREFIX: Final = (("ent--", "Entity"), ("ana--", "AnalysisNote"), ("scn--", "Scenario"))


def classify(obj: JsonObject) -> str:
    """The ``$defs`` name of ``obj``'s type. Raises :class:`UnknownTypeError`."""
    if "specversion" in obj:
        kind = obj.get("type")
        if isinstance(kind, str) and kind.startswith(_RAW_TYPE_PREFIX):
            return "RawRecord"
        if kind in _INCIDENT_TYPES:
            return "IncidentMessage"
        raise UnknownTypeError("unknown envelope type")
    if "class_uid" in obj:
        class_uid = obj["class_uid"]
        known = isinstance(class_uid, int) and not isinstance(class_uid, bool)
        return _FINDINGS_BY_CLASS.get(class_uid, "ocsf.Event") if known else "ocsf.Event"
    if obj.get("type") == "indicator":
        return "stix.Indicator"
    if "incident" in obj and "udm_version" in obj:
        return "IncidentBundle"
    object_id = obj.get("id")
    names = [n for p, n in _BY_ID_PREFIX if isinstance(object_id, str) and object_id.startswith(p)]
    if not names:
        raise UnknownTypeError("object matches no canonical type")
    return names[0]


def parse(obj: JsonObject) -> BaseModel:
    """Validate ``obj`` as the type :func:`classify` names. Raises ``ValidationError``."""
    name = classify(obj)
    if name == "ocsf.Event":
        return _EVENT.validate_python(obj)
    return _BY_NAME[name].model_validate(obj)
