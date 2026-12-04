"""Drift between the pydantic mirror and ``udm.schema.json`` (the source of truth).

For every schema object type there is exactly one model, and for each they agree on: property
names, which are required, openness (closed iff the schema closes it), enum/const values, string
patterns, length/item/property bounds, numeric bounds and union alternatives (recursively into
array items). Per-class overlays (e.g. ``metadata.uid`` narrowed by each event class) have their
own mirror entries.
A schema change that the mirror does not follow fails here.
"""

from __future__ import annotations

import copy
import re
import types
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, Union, get_args, get_origin

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError
from pydantic.fields import FieldInfo

from sentinel_udm import cloudevents, model, ocsf, primitives, stix

# Schema `$defs` path (with an optional property path for inline objects) → mirror model.
MIRRORS: list[tuple[str, tuple[str, ...], type[BaseModel]]] = [
    ("Producer", (), model.Producer),
    ("RawRecord", (), cloudevents.RawRecord),
    ("IncidentMessage", (), cloudevents.IncidentMessage),
    ("ocsf.Product", (), ocsf.Product),
    ("ocsf.Metadata", (), ocsf.Metadata),
    ("ocsf.FileActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.ProcessActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.Authentication", ("metadata",), ocsf.EventMetadata),
    ("ocsf.NetworkActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.SmbActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.WindowsServiceActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.HttpActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.DnsActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.ApiActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.DatastoreActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.FileHostingActivity", ("metadata",), ocsf.EventMetadata),
    ("ocsf.DetectionFinding", ("metadata",), ocsf.FindingMetadata),
    ("ocsf.IncidentFinding", ("metadata",), ocsf.IncidentMetadata),
    ("ocsf.Os", (), ocsf.Os),
    ("ocsf.Device", (), ocsf.Device),
    ("ocsf.User", (), ocsf.User),
    ("ocsf.Fingerprint", (), ocsf.Fingerprint),
    ("ocsf.File", (), ocsf.File),
    ("ocsf.Process", (), ocsf.Process),
    ("ocsf.Session", (), ocsf.Session),
    ("ocsf.Actor", (), ocsf.Actor),
    ("ocsf.Location", (), ocsf.Location),
    ("ocsf.NetworkEndpoint", (), ocsf.NetworkEndpoint),
    ("ocsf.ConnectionInfo", (), ocsf.ConnectionInfo),
    ("ocsf.Observable", (), ocsf.Observable),
    ("ocsf.Tactic", (), ocsf.Tactic),
    ("ocsf.Technique", (), ocsf.Technique),
    ("ocsf.SubTechnique", (), ocsf.SubTechnique),
    ("ocsf.Mitigation", (), ocsf.Mitigation),
    ("ocsf.Attack", (), ocsf.Attack),
    ("ocsf.Analytic", (), ocsf.Analytic),
    ("ocsf.RelatedEvent", (), ocsf.RelatedEvent),
    ("ocsf.FindingInfo", (), ocsf.FindingInfo),
    ("ocsf.Osint", (), ocsf.Osint),
    ("ocsf.WinService", (), ocsf.WinService),
    ("ocsf.Service", (), ocsf.Service),
    ("ocsf.Url", (), ocsf.Url),
    ("ocsf.HttpRequest", (), ocsf.HttpRequest),
    ("ocsf.HttpResponse", (), ocsf.HttpResponse),
    ("ocsf.NetworkTraffic", (), ocsf.NetworkTraffic),
    ("ocsf.DnsQuery", (), ocsf.DnsQuery),
    ("ocsf.DnsAnswer", (), ocsf.DnsAnswer),
    ("ocsf.Request", (), ocsf.Request),
    ("ocsf.Response", (), ocsf.Response),
    ("ocsf.Api", (), ocsf.Api),
    ("ocsf.ResourceDetails", (), ocsf.ResourceDetails),
    ("ocsf.Database", (), ocsf.Database),
    ("ocsf.Table", (), ocsf.Table),
    ("ocsf.QueryInfo", (), ocsf.QueryInfo),
    ("ocsf.BaseEvent", (), ocsf.BaseEvent),
    ("ocsf.FileActivity", (), ocsf.FileActivity),
    ("ocsf.ProcessActivity", (), ocsf.ProcessActivity),
    ("ocsf.Authentication", (), ocsf.Authentication),
    ("ocsf.NetworkActivity", (), ocsf.NetworkActivity),
    ("ocsf.SmbActivity", (), ocsf.SmbActivity),
    ("ocsf.WindowsServiceActivity", (), ocsf.WindowsServiceActivity),
    ("ocsf.HttpActivity", (), ocsf.HttpActivity),
    ("ocsf.DnsActivity", (), ocsf.DnsActivity),
    ("ocsf.ApiActivity", (), ocsf.ApiActivity),
    ("ocsf.DatastoreActivity", (), ocsf.DatastoreActivity),
    ("ocsf.FileHostingActivity", (), ocsf.FileHostingActivity),
    ("ocsf.DetectionFinding", (), ocsf.DetectionFinding),
    ("ocsf.DetectionFinding", ("finding_info",), ocsf.DetectionFindingInfo),
    ("ocsf.IncidentFinding", (), ocsf.IncidentFinding),
    ("stix.KillChainPhase", (), stix.KillChainPhase),
    ("stix.Indicator", (), stix.Indicator),
    ("Entity", (), model.Entity),
    ("TechniqueStep", (), model.TechniqueStep),
    ("Claim", (), model.Claim),
    ("HuntQuery", (), model.HuntQuery),
    ("AnalysisNote", (), model.AnalysisNote),
    ("AnalysisNote", ("analyst",), model.Analyst),
    ("IncidentBundle", (), model.IncidentBundle),
    ("ExpectedIncident", (), model.ExpectedIncident),
    ("Scenario", (), model.Scenario),
    ("Scenario", ("files",), model.ScenarioFiles),
]

# Object `$defs` without a model of their own, and why.
NOT_MIRRORED = {
    "cloudevents.Envelope": "abstract; its concrete forms are RawRecord and IncidentMessage",
    "WireIncidentBundle": "IncidentBundle plus a severity rule, enforced by integrity.check_wire",
}
# ocsf.Event is a oneOf union, not an object: see test_event_union_matches_one_of.


@dataclass
class Facts:
    enum: frozenset[object] | None = None
    patterns: set[str] = field(default_factory=set)
    min_length: int | None = None
    max_length: int | None = None
    ge: float | None = None
    le: float | None = None
    items: Facts | None = None
    variants: list[str] | None = None  # repr of each non-trivial union alternative, sorted

    def set_variants(self, alternatives: list[Facts]) -> None:
        """Record union alternatives, unless none of them carries a constraint."""
        if any(a != Facts() for a in alternatives):
            self.variants = sorted(repr(a) for a in alternatives)


# --------------------------------------------------------------------------- schema side


def _defs(schema: dict[str, Any]) -> dict[str, Any]:
    defs: dict[str, Any] = schema["$defs"]
    return defs


def _deref(node: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    """Resolve ``$ref``; sibling keywords narrow the target (``properties`` merge, not replace)."""
    while "$ref" in node:
        target = defs[node["$ref"].removeprefix("#/$defs/")]
        overlay = {k: v for k, v in node.items() if k != "$ref"}
        merged = {**target, **overlay}
        if "properties" in target and "properties" in overlay:
            merged["properties"] = _merge(target["properties"], overlay["properties"])
        if "required" in target and "required" in overlay:
            merged["required"] = [*target["required"], *overlay["required"]]
        node = merged
    return node


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in extra.items():
        merged[key] = {**merged.get(key, {}), **value}
    return merged


def _object(node: dict[str, Any], defs: dict[str, Any]) -> tuple[dict[str, Any], set[str], bool]:
    """(properties, required, closed) of an object schema, flattening ``allOf``."""
    node = _deref(node, defs)
    props: dict[str, Any] = {}
    required: set[str] = set()
    closed = False
    for part in node.get("allOf", []):
        p, r, c = _object(part, defs)
        props = _merge(props, p)
        required |= r
        closed = closed or c
    props = _merge(props, node.get("properties", {}))
    required |= set(node.get("required", []))
    closed = (
        closed
        or node.get("additionalProperties") is False
        or node.get("unevaluatedProperties") is False
    )
    return props, required, closed


def _locate(defs: dict[str, Any], def_name: str, path: tuple[str, ...]) -> dict[str, Any]:
    node: dict[str, Any] = defs[def_name]
    for prop in path:
        props, _, _ = _object(node, defs)
        node = props[prop]
    return node


def _schema_facts(node: dict[str, Any], defs: dict[str, Any]) -> Facts:
    node = _deref(node, defs)
    facts = Facts()
    if "enum" in node:
        facts.enum = frozenset(node["enum"])
    if "const" in node:  # allOf may merge an envelope enum with a narrowing const: intersect
        const = frozenset([node["const"]])
        facts.enum = const if facts.enum is None else facts.enum & const
    if "pattern" in node:
        facts.patterns.add(node["pattern"])
    facts.min_length = node.get("minLength", node.get("minItems", node.get("minProperties")))
    facts.max_length = node.get("maxLength", node.get("maxItems", node.get("maxProperties")))
    facts.ge = node.get("minimum")
    facts.le = node.get("maximum")
    alternatives = [*node.get("anyOf", []), *node.get("oneOf", [])]
    if alternatives:
        facts.set_variants([_schema_facts(a, defs) for a in alternatives])
    if "items" in node:
        facts.items = _schema_facts(node["items"], defs)
    if facts.enum is not None and facts.patterns:
        # allOf merged an enum with a pattern (IncidentMessage.type): the enum binds, provided
        # every value also satisfies the pattern.
        for pattern in facts.patterns:
            assert all(re.search(pattern, str(v)) for v in facts.enum), pattern
        facts.patterns = set()
    return facts


# ---------------------------------------------------------------------------- model side


def _absorb(facts: Facts, meta: object) -> None:
    if isinstance(meta, FieldInfo):
        for inner in meta.metadata:
            _absorb(facts, inner)
        return
    if (pattern := getattr(meta, "pattern", None)) is not None:
        facts.patterns.add(pattern)
    if (min_length := getattr(meta, "min_length", None)) is not None:
        facts.min_length = min_length
    if (max_length := getattr(meta, "max_length", None)) is not None:
        facts.max_length = max_length
    if (ge := getattr(meta, "ge", None)) is not None:
        facts.ge = ge
    if (le := getattr(meta, "le", None)) is not None:
        facts.le = le


def _model_facts(tp: Any, metadata: list[Any] | tuple[Any, ...] = ()) -> Facts:
    facts = Facts()
    for meta in metadata:
        _absorb(facts, meta)
    while True:
        origin = get_origin(tp)
        if origin is Annotated:
            inner, *metas = get_args(tp)
            for meta in metas:
                _absorb(facts, meta)
            tp = inner
            continue
        if origin in (Union, types.UnionType):
            members = [a for a in get_args(tp) if a is not type(None)]
            if len(members) == 1:
                tp = members[0]
                continue
            facts.set_variants([_model_facts(m) for m in members])
            return facts
        break
    if origin is Literal:
        facts.enum = frozenset(get_args(tp))
    elif origin is tuple:
        facts.items = _model_facts(get_args(tp)[0])
    return facts


def _drop_implied_min_length(facts: Facts) -> None:
    """An ID pattern already implies ``minLength: 1`` (the envelope adds both to ``id``)."""
    if facts.patterns and facts.min_length == 1:
        facts.min_length = None
    if facts.items is not None:
        _drop_implied_min_length(facts.items)


# --------------------------------------------------------------------------------- tests


def _id(entry: tuple[str, tuple[str, ...], type[BaseModel]]) -> str:
    def_name, path, _ = entry
    return ".".join((def_name, *path))


def _differences(
    schema: dict[str, Any], entry: tuple[str, tuple[str, ...], type[BaseModel]]
) -> list[str]:
    def_name, path, mirror = entry
    defs = _defs(schema)
    props, required, closed = _object(_locate(defs, def_name, path), defs)
    # Keyed by JSON name: a field whose OCSF name is a Python keyword (``class``) has an alias.
    fields = {info.alias or name: info for name, info in mirror.model_fields.items()}
    problems: list[str] = []
    if set(fields) != set(props):
        problems.append(f"properties: model {sorted(fields)} != schema {sorted(props)}")
        return problems
    model_required = {n for n, f in fields.items() if f.is_required()}
    if model_required != required:
        problems.append(f"required: model {sorted(model_required)} != schema {sorted(required)}")
    if (mirror.model_config.get("extra") == "forbid") != closed:
        problems.append(f"openness: schema closed={closed}")
    for name, info in fields.items():
        expected = _schema_facts(props[name], defs)
        actual = _model_facts(info.annotation, info.metadata)
        if mirror is model.Claim and name == "evidence_refs":
            # One combined pattern vs. the schema's anyOf of four; see test_evidence_ref_*.
            assert expected.items is not None
            assert actual.items is not None
            expected.items.patterns = actual.items.patterns = set()
            expected.items.variants = actual.items.variants = None
        _drop_implied_min_length(expected)
        _drop_implied_min_length(actual)
        if actual != expected:
            problems.append(f"{name}: model {actual} != schema {expected}")
    return problems


@pytest.mark.parametrize("entry", MIRRORS, ids=[_id(m) for m in MIRRORS])
def test_model_matches_schema(
    schema: dict[str, Any], entry: tuple[str, tuple[str, ...], type[BaseModel]]
) -> None:
    assert _differences(schema, entry) == []


def _entry(def_name: str, path: tuple[str, ...] = ()) -> tuple[str, tuple[str, ...], Any]:
    return next(m for m in MIRRORS if m[0] == def_name and m[1] == path)


@pytest.mark.parametrize(
    ("def_name", "mutate"),
    [
        ("Entity", lambda d: d["Entity"]["required"].append("criticality")),
        ("Entity", lambda d: d["Entity"]["properties"].update(owner={"type": "string"})),
        ("Entity", lambda d: d["Entity"].pop("additionalProperties")),
        ("ocsf.Device", lambda d: d["ocsf.Device"]["properties"]["type_id"]["enum"].append(16)),
        ("ocsf.Event", lambda d: d["SeverityId"]["enum"].append(7)),
        ("TechniqueStep", lambda d: d["TechniqueId"].update(pattern="^T[0-9]{4}$")),
        ("ocsf.Attack", lambda d: d["ocsf.Attack"]["properties"].pop("mitigation")),
        ("IncidentBundle", lambda d: d["IncidentBundle"]["properties"]["chain"].pop("minItems")),
        ("Claim", lambda d: d["Claim"]["properties"]["confidence"].update(maximum=100)),
        ("Scenario", lambda d: d["Scenario"]["properties"].pop("atlas_version")),
        ("Claim", lambda d: d["Claim"]["properties"]["statement"].update(maxLength=4000)),
        (
            "HuntQuery",
            lambda d: d["HuntQuery"]["properties"]["query"]["oneOf"][1].pop("maxProperties"),
        ),
        ("AnalysisNote", lambda d: d["AnalysisNote"]["properties"]["claims"].pop("maxItems")),
        (
            "AnalysisNote",
            lambda d: d["AnalysisNote"]["properties"]["detection_loop"]["enum"].append("outer"),
        ),
        (
            "ocsf.SmbActivity.metadata",
            lambda d: d["ocsf.SmbActivity"]["allOf"][1]["properties"].pop("metadata"),
        ),
        ("ocsf.IncidentFinding.metadata", lambda d: d["IncidentId"].update(pattern="^inc--.*$")),
        ("ocsf.Metadata", lambda d: d["ocsf.Metadata"]["properties"].pop("event_code")),
        # Plan 0006 step A: the source-normalisation classes and objects.
        ("ocsf.BaseEvent", lambda d: d["ocsf.BaseEvent"]["properties"].pop("status_code")),
        (
            "ocsf.Url",
            lambda d: d["ocsf.Url"]["properties"]["category_ids"]["items"]["enum"].append(2),
        ),
        ("ocsf.DnsQuery", lambda d: d["ocsf.DnsQuery"]["properties"].pop("class")),
        ("ocsf.DnsAnswer", lambda d: d["ocsf.DnsAnswer"]["required"].clear()),
        (
            "ocsf.DnsActivity",
            lambda d: d["ocsf.DnsActivity"]["allOf"][1]["properties"]["activity_id"]["enum"].append(
                3
            ),
        ),
        (
            "ocsf.ApiActivity",
            lambda d: d["ocsf.ApiActivity"]["allOf"][1]["required"].remove("src_endpoint"),
        ),
        (
            "ocsf.Authentication",
            lambda d: d["ocsf.Authentication"]["allOf"][1]["properties"]["status_id"]["enum"].pop(),
        ),
        (
            "ocsf.HttpActivity.metadata",
            lambda d: d["ocsf.HttpActivity"]["allOf"][1]["properties"].pop("metadata"),
        ),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_drift_is_detected(schema: dict[str, Any], def_name: str, mutate: Any) -> None:
    """A schema change the mirror has not followed must fail the comparison."""
    mutated = copy.deepcopy(schema)
    mutate(mutated["$defs"])
    if def_name == "ocsf.Event":  # SeverityId is used by every event; check one of them
        def_name = "ocsf.SmbActivity"
    name, overlay, _ = def_name.partition(".metadata")
    entry = _entry(name, ("metadata",) if overlay else ())
    assert _differences(schema, entry) == []
    assert _differences(mutated, entry) != []


def test_every_schema_object_has_a_mirror(schema: dict[str, Any]) -> None:
    defs = _defs(schema)
    objects = {
        name
        for name, node in defs.items()
        if _object(node, defs)[0] or node.get("type") == "object"
    }
    mirrored = {def_name for def_name, path, _ in MIRRORS if not path}
    assert objects - mirrored == set(NOT_MIRRORED)


def test_event_union_matches_one_of(schema: dict[str, Any]) -> None:
    defs = _defs(schema)
    refs = [m["$ref"].removeprefix("#/$defs/") for m in defs["ocsf.Event"]["oneOf"]]
    by_name = {f"ocsf.{cls.__name__}": cls for cls in ocsf.EVENT_CLASSES}
    assert refs == list(by_name)
    union_members = get_args(get_args(ocsf.Event)[0])
    assert union_members == ocsf.EVENT_CLASSES


ALIASES: list[tuple[str, Any]] = [
    ("UdmVersion", model.UdmVersion),
    ("OcsfVersion", ocsf.OcsfVersion),
    ("Origin", primitives.Origin),
    ("OriginLabel", primitives.OriginLabel),
    ("Tlp", primitives.Tlp),
    ("SeverityId", primitives.SeverityId),
    ("SentinelSeverityId", primitives.SentinelSeverityId),
    ("Timestamp", primitives.Timestamp),
    ("SafeToken", primitives.SafeToken),
    ("ModelId", primitives.ModelId),
    ("ForwardedSeverityId", primitives.ForwardedSeverityId),
    ("EntityType", model.EntityType),
    ("Criticality", model.Criticality),
    ("LogId", primitives.LogId),
    ("EventId", primitives.EventId),
    ("EntityId", primitives.EntityId),
    ("FindingId", primitives.FindingId),
    ("IncidentId", primitives.IncidentId),
    ("AnalysisId", primitives.AnalysisId),
    ("ScenarioId", primitives.ScenarioId),
    ("StixIndicatorId", primitives.StixIndicatorId),
    ("TechniqueId", primitives.TechniqueId),
    ("TacticId", primitives.TacticId),
    ("SourceType", primitives.SourceType),
    ("EpochMillis", primitives.EpochMillis),
]


@pytest.mark.parametrize(("def_name", "alias"), ALIASES, ids=[a for a, _ in ALIASES])
def test_primitive_matches_schema(schema: dict[str, Any], def_name: str, alias: Any) -> None:
    defs = _defs(schema)
    assert _model_facts(alias) == _schema_facts(defs[def_name], defs)


def test_constant_sets_match_schema(schema: dict[str, Any]) -> None:
    defs = _defs(schema)
    assert set(defs["OriginLabel"]["enum"]) == primitives.ORIGIN_LABELS
    assert set(defs["ForwardedSeverityId"]["enum"]) == primitives.FORWARDED_SEVERITY_IDS
    assert set(defs["SeverityId"]["enum"]) == set(primitives.SEVERITY_NAMES)
    assert defs["UdmVersion"]["const"] == primitives.UDM_VERSION
    assert defs["OcsfVersion"]["const"] == primitives.OCSF_VERSION


EVIDENCE_SAMPLES = [
    "evt--9e321644-213a-567a-b8af-4a0736790246",
    "ent--ff0c7d46-6ead-51eb-87a7-52a3626ce2fb",
    "fnd--feb09c84-4611-5bfc-a6b3-aa55d5ea65d7",
    "indicator--ea041832-7ba2-5fe8-bba7-e21c33a5c993",
    "inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72",
    "ana--67aec873-c83a-5458-8962-37e638ee6955",
    "log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f",
    "evt--9E321644-213a-567a-b8af-4a0736790246",
    "evt--9e321644-213a-567a-b8af-4a0736790246x",
    "indicator--ea041832",
]


@pytest.mark.parametrize("ref", EVIDENCE_SAMPLES)
def test_evidence_ref_agrees_with_schema(validate: Any, ref: str) -> None:
    ours = True
    try:
        TypeAdapter(primitives.EvidenceRef).validate_python(ref)
    except ValidationError:
        ours = False
    assert ours == (validate("EvidenceRef", ref) == [])
