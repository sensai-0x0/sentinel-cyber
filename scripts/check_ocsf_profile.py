"""Check the canonical model and data against the real OCSF definitions (drift check, ADR 0006).

    scripts/fetch-ocsf.sh
    python3 -I scripts/check_ocsf_profile.py [--ocsf DIR] [PATH ...]

Two checks, both deterministic and offline:

1. Schema: every OCSF-backed $def in schemas/udm/v2/udm.schema.json names only attributes that
   exist on that OCSF class or object, its class_uid constants are right, and every enum it
   lists is a subset of the OCSF enum.
2. Data: every OCSF object found in PATHs (JSON/NDJSON; default: the v2 examples and the
   synthetic scenarios) uses only attributes defined for its class (including profiles and
   extensions), recursively through objects; every *_id enum value exists; type_uid equals
   class_uid * 100 + activity_id; observable type_ids exist; metadata.version is the pinned version.

Exit 0 when clean, 1 when drift is found, 2 on usage errors. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.10.0"
SCHEMA = ROOT / "schemas/udm/v2/udm.schema.json"
THREATS = ROOT / "schemas/threats/known-threats.v1.json"
EXTENSIONS = ["windows"]  # the OCSF extensions the canonical model uses (ADR 0006)
DEFAULT_PATHS = [ROOT / "schemas/udm/v2/examples", ROOT / "siem/incoming/synthetic"]

# Sentinel schema $def → OCSF class or object name.
CLASS_DEFS = {
    "ocsf.BaseEvent": "base_event",
    "ocsf.FileActivity": "file_activity",
    "ocsf.ProcessActivity": "process_activity",
    "ocsf.Authentication": "authentication",
    "ocsf.NetworkActivity": "network_activity",
    "ocsf.SmbActivity": "smb_activity",
    "ocsf.WindowsServiceActivity": "windows_service_activity",
    "ocsf.HttpActivity": "http_activity",
    "ocsf.DnsActivity": "dns_activity",
    "ocsf.ApiActivity": "api_activity",
    "ocsf.DatastoreActivity": "datastore_activity",
    "ocsf.FileHostingActivity": "file_hosting",
    "ocsf.DetectionFinding": "detection_finding",
    "ocsf.IncidentFinding": "incident_finding",
}
OBJECT_DEFS = {
    "ocsf.Product": "product",
    "ocsf.Metadata": "metadata",
    "ocsf.Os": "os",
    "ocsf.Device": "device",
    "ocsf.User": "user",
    "ocsf.Fingerprint": "fingerprint",
    "ocsf.File": "file",
    "ocsf.Process": "process",
    "ocsf.Actor": "actor",
    "ocsf.NetworkEndpoint": "network_endpoint",
    "ocsf.ConnectionInfo": "network_connection_info",
    "ocsf.Observable": "observable",
    "ocsf.Tactic": "tactic",
    "ocsf.Technique": "technique",
    "ocsf.SubTechnique": "sub_technique",
    "ocsf.Attack": "attack", "ocsf.Mitigation": "mitigation",
    "ocsf.Analytic": "analytic",
    "ocsf.RelatedEvent": "related_event",
    "ocsf.FindingInfo": "finding_info",
    "ocsf.Osint": "osint",
    "ocsf.WinService": "win_service",
    "ocsf.Session": "session",
    "ocsf.Location": "location",
    "ocsf.Service": "service",
    "ocsf.Url": "url",
    "ocsf.HttpRequest": "http_request",
    "ocsf.HttpResponse": "http_response",
    "ocsf.NetworkTraffic": "network_traffic",
    "ocsf.DnsQuery": "dns_query",
    "ocsf.DnsAnswer": "dns_answer",
    "ocsf.Request": "request",
    "ocsf.Response": "response",
    "ocsf.Api": "api",
    "ocsf.ResourceDetails": "resource_details",
    "ocsf.Database": "database",
    "ocsf.Table": "table",
    "ocsf.QueryInfo": "query_info",
}


class Ocsf:
    """Resolved OCSF classes and objects: inheritance, profiles, extensions and dictionaries merged."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.dictionary: dict[str, dict[str, Any]] = {}
        self.types: dict[str, dict[str, Any]] = {}
        self.raw_objects: dict[str, dict[str, Any]] = {}
        self.raw_events: dict[str, dict[str, Any]] = {}
        self.event_ext: dict[str, int] = {}
        self._load(root, None)
        for ext in EXTENSIONS:
            self._load(
                root / "extensions" / ext,
                int(_read(root / "extensions" / ext / "extension.json")["uid"]),
            )
        self.categories = {
            k: int(v["uid"]) for k, v in _read(root / "categories.json")["attributes"].items()
        }
        self._cache: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}

    def _load(self, base: Path, ext_uid: int | None) -> None:
        d = _read(base / "dictionary.json") if (base / "dictionary.json").exists() else {}
        self.dictionary.update(d.get("attributes", {}))
        self.types.update(d.get("types", {}).get("attributes", {}))
        for f in sorted((base / "objects").glob("*.json")):
            o = _read(f)
            if "name" in o:
                self.raw_objects[o["name"]] = o
            else:  # extension patch: adds attributes to an existing object
                _patch(self.raw_objects[o["extends"]], o)
        for f in sorted((base / "events").rglob("*.json")):
            e = _read(f)
            if "name" not in e:
                _patch(self.raw_events[e["extends"]], e)
                continue
            self.raw_events[e["name"]] = e
            if ext_uid is not None:
                self.event_ext[e["name"]] = ext_uid

    def _attrs(self, kind: str, name: str) -> dict[str, dict[str, Any]]:
        key = (kind, name)
        if key in self._cache:
            return self._cache[key]
        table = self.raw_events if kind == "event" else self.raw_objects
        node = table[name]
        attrs: dict[str, dict[str, Any]] = {}
        if node.get("extends"):
            attrs.update(self._attrs(kind, node["extends"]))
        for inc in node.get("attributes", {}).get("$include", []):
            attrs.update(_read(self.root / inc).get("attributes", {}))
        for k, v in node.get("attributes", {}).items():
            if k != "$include":
                attrs[k] = {**attrs.get(k, {}), **v}
        merged = {k: {**self.dictionary.get(k, {}), **v} for k, v in attrs.items()}
        self._cache[key] = merged
        return merged

    def event(self, name: str) -> dict[str, dict[str, Any]]:
        return self._attrs("event", name)

    def obj(self, name: str) -> dict[str, dict[str, Any]]:
        return self._attrs("object", name)

    def _inherited(self, name: str, key: str) -> Any:
        node: dict[str, Any] | None = self.raw_events.get(name)
        while node is not None:
            if key in node:
                return node[key]
            node = self.raw_events.get(node.get("extends", ""))
        return None

    def class_uid(self, name: str) -> int:
        e = self.raw_events[name]
        cat = self.categories[self._inherited(name, "category")]
        return self.event_ext.get(name, 0) * 100_000 + cat * 1000 + int(e["uid"])

    def class_by_uid(self) -> dict[int, str]:
        return {
            self.class_uid(n): n
            for n, e in self.raw_events.items()
            if "uid" in e and self._inherited(n, "category")
        }

    def observable_type_ids(self) -> set[int]:
        ids = {0, 99}
        for src in (
            self.types.values(),
            self.raw_objects.values(),
            self.dictionary.values(),
        ):
            ids |= {int(v["observable"]) for v in src if "observable" in v}
        return ids


def _patch(target: dict[str, Any], patch: dict[str, Any]) -> None:
    attrs = target.setdefault("attributes", {})
    for k, v in patch.get("attributes", {}).items():
        if k == "$include":
            attrs.setdefault("$include", []).extend(v if isinstance(v, list) else [v])
        else:
            attrs[k] = {**attrs.get(k, {}), **v}


def _read(path: Path) -> dict[str, Any]:
    return dict(json.loads(path.read_text()))


GENERATED = {
    "class_uid",
    "category_uid",
    "type_uid",
}  # computed by OCSF, checked separately


def _enum(attr: dict[str, Any]) -> set[int] | None:
    """Integer enum values; OCSF implicitly defines 0 (Unknown) and 99 (Other) for every *_id enum."""
    e = attr.get("enum")
    if not isinstance(e, dict) or not all(k.lstrip("-").isdigit() for k in e):
        return None
    return {int(k) for k in e} | {0, 99}


# --------------------------------------------------------------------------- schema check
def check_schema(ocsf: Ocsf, schema: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    defs = schema["$defs"]
    for def_name, target in [*CLASS_DEFS.items(), *OBJECT_DEFS.items()]:
        attrs = ocsf.event(target) if def_name in CLASS_DEFS else ocsf.obj(target)
        for props in _def_properties(defs[def_name]):
            for prop, spec in props.items():
                if prop not in attrs:
                    if (
                        prop.endswith("_dt")
                        and attrs.get(prop.removesuffix("_dt"), {}).get("type") == "timestamp_t"
                    ):
                        continue
                    problems.append(f"schema {def_name}.{prop}: not an attribute of OCSF {target}")
                    continue
                allowed = None if prop in GENERATED else _enum(attrs[prop])
                listed = spec.get("enum", spec.get("items", {}).get("enum"))  # or *_ids items
                if allowed is not None and isinstance(listed, list):
                    extra = sorted(set(listed) - allowed)
                    if extra:
                        problems.append(
                            f"schema {def_name}.{prop}: enum values {extra} not in OCSF"
                        )
        if def_name in CLASS_DEFS and target != "base_event":
            uid = _const_class_uid(defs[def_name])
            if uid != ocsf.class_uid(target):
                problems.append(
                    f"schema {def_name}: class_uid {uid} != OCSF {ocsf.class_uid(target)}"
                )
    return problems


def _def_properties(d: dict[str, Any]) -> Iterator[dict[str, Any]]:
    if "properties" in d:
        yield d["properties"]
    for sub in d.get("allOf", []):
        if "$ref" not in sub:
            yield from _def_properties(sub)


def _const_class_uid(d: dict[str, Any]) -> int | None:
    for props in _def_properties(d):
        if "class_uid" in props and "const" in props["class_uid"]:
            return int(props["class_uid"]["const"])
    return None


# --------------------------------------------------------------------------- data check
def check_value(
    ocsf: Ocsf,
    attrs: dict[str, dict[str, Any]],
    value: dict[str, Any],
    where: str,
    obs_ids: set[int],
) -> list[str]:
    problems: list[str] = []
    for k, v in value.items():
        path = f"{where}.{k}"
        if k not in attrs:
            base_attr = attrs.get(k.removesuffix("_dt"), {})
            if k.endswith("_dt") and base_attr.get("type") == "timestamp_t":
                continue  # datetime profile: every timestamp_t gets a datetime_t sibling
            problems.append(f"{path}: not an OCSF attribute here")
            continue
        a = attrs[k]
        allowed = (
            None
            if k in GENERATED
            or (k == "type_id" and where.endswith("]") and ".observables[" in where)
            else _enum(a)
        )
        values = v if isinstance(v, list) else [v]  # *_ids attributes are arrays of enum values
        for x in values if allowed is not None else []:
            if isinstance(x, int) and x not in allowed:
                problems.append(f"{path}: {x} not in OCSF enum {sorted(allowed)}")
        t = a.get("type", "")
        if t in ocsf.raw_objects and t != "object":
            items = v if isinstance(v, list) else [v]
            for i, item in enumerate(items):
                if isinstance(item, dict):
                    sub = f"{path}[{i}]" if isinstance(v, list) else path
                    problems += check_value(ocsf, ocsf.obj(t), item, sub, obs_ids)
    return problems


def check_threats(ocsf: Ocsf, by_uid: dict[int, str], catalogue: dict[str, Any]) -> list[str]:
    """Every known threat names an OCSF class that exists and activities that class defines."""
    problems: list[str] = []
    if catalogue.get("ocsf_version") != VERSION:
        problems.append(f"threats: ocsf_version {catalogue.get('ocsf_version')} != {VERSION}")
    for threat in catalogue.get("threats", []):
        where = f"threats {threat.get('id')}"
        uid = threat.get("ocsf", {}).get("class_uid")
        name = by_uid.get(uid) if isinstance(uid, int) else None
        if name is None:
            problems.append(f"{where}: class_uid {uid} is not an OCSF {VERSION} class")
            continue
        allowed = _enum(ocsf._attrs("event", name).get("activity_id", {})) or set()
        for activity in threat["ocsf"].get("activity_ids", []):
            if activity not in allowed:
                problems.append(f"{where}: activity_id {activity} not defined for {name}")
    return problems


def check_event(
    ocsf: Ocsf,
    by_uid: dict[int, str],
    ev: dict[str, Any],
    where: str,
    obs_ids: set[int],
) -> list[str]:
    cls = by_uid.get(ev.get("class_uid", -1))
    if cls is None:
        return [f"{where}: unknown class_uid {ev.get('class_uid')}"]
    problems = check_value(ocsf, ocsf.event(cls), ev, where, obs_ids)
    if ev.get("category_uid") != ev["class_uid"] % 100_000 // 1000:
        problems.append(f"{where}: category_uid {ev.get('category_uid')} does not match class_uid")
    if ev.get("type_uid") != ev["class_uid"] * 100 + ev.get("activity_id", -1):
        problems.append(f"{where}: type_uid {ev.get('type_uid')} != class_uid*100+activity_id")
    if ev.get("metadata", {}).get("version") != VERSION:
        problems.append(f"{where}: metadata.version is not {VERSION}")
    for i, o in enumerate(ev.get("observables", [])):
        if o.get("type_id") not in obs_ids:
            problems.append(
                f"{where}.observables[{i}].type_id: {o.get('type_id')} is not an OCSF observable type"
            )
    return problems


def ocsf_objects(obj: Any, where: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield every top-level OCSF event or finding inside a record, bundle or message."""
    if not isinstance(obj, dict):
        return
    if "class_uid" in obj:
        yield where, obj
        return
    if obj.get("specversion") and isinstance(obj.get("data"), dict) and "incident" in obj["data"]:
        yield from ocsf_objects(obj["data"], f"{where}.data")
        return
    if "incident" in obj and "udm_version" in obj:
        yield f"{where}.incident", obj["incident"]
        for key in ("findings", "events"):
            for i, x in enumerate(obj.get(key, [])):
                yield f"{where}.{key}[{i}]", x


def iter_files(paths: list[Path]) -> Iterator[Path]:
    for p in paths:
        if p.is_dir():
            yield from sorted(
                f
                for f in p.rglob("*")
                if f.suffix in {".json", ".ndjson"} and not f.name.endswith(".schema.json")
            )
        elif p.exists():
            yield p


def load(path: Path) -> Iterator[tuple[str, Any]]:
    if path.suffix == ".ndjson":
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if line.strip():
                yield f"{path.name}:{n}", json.loads(line)
    else:
        yield path.name, json.loads(path.read_text())


def main() -> int:
    ap = argparse.ArgumentParser(description="Check the canonical model and data against OCSF.")
    ap.add_argument("--ocsf", type=Path, default=ROOT / ".cache/ocsf" / VERSION)
    ap.add_argument("paths", nargs="*", type=Path)
    a = ap.parse_args()
    if not (a.ocsf / "version.json").exists():
        print(
            f"OCSF definitions not found at {a.ocsf}; run scripts/fetch-ocsf.sh",
            file=sys.stderr,
        )
        return 2
    got = _read(a.ocsf / "version.json").get("version")
    if got != VERSION:
        print(f"OCSF definitions are {got}, expected {VERSION}", file=sys.stderr)
        return 2
    ocsf = Ocsf(a.ocsf)
    problems = check_schema(ocsf, _read(SCHEMA))
    by_uid, obs_ids = ocsf.class_by_uid(), ocsf.observable_type_ids()
    problems += check_threats(ocsf, by_uid, _read(THREATS))
    checked = 0
    for f in iter_files(a.paths or DEFAULT_PATHS):
        for where, obj in load(f):
            for w, ev in ocsf_objects(obj, where):
                checked += 1
                problems += check_event(ocsf, by_uid, ev, w, obs_ids)
    for p in problems:
        print(p)
    print(
        f"{'DRIFT' if problems else 'OK'}: {len(problems)} problem(s); schema, threat catalogue + "
        f"{checked} OCSF object(s) "
        f"checked against OCSF {VERSION}"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
