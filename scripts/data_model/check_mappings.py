#!/usr/bin/env python3
"""Check the declarative mappings in `data-model/v1/mappings/` against pinned OCSF 1.10.0.

Usage (PyYAML is the only dependency; the OCSF definitions come from scripts/fetch-ocsf.sh):

    uv run --isolated --no-project --with pyyaml -- python scripts/data_model/check_mappings.py

For every kind of every mapping it checks that:
- the class exists, with that uid, name, category uid and category name;
- the activity id is one the class defines (or 99 Other), with its caption unless it is Other;
- type_uid = class_uid * 100 + activity_id, and the status is a known status_id;
- every target attribute path (`to`, `copy_of`, entity `observable`) resolves in the class,
  through objects, and that an attribute only a profile adds has its profile in `profiles`;
- every `<attr>_id` value a lookup writes is in that attribute's OCSF enum, with its caption;
- every transform and lookup the mapping names is defined (here, in the README or in the file);
- every entity type is a Sentinel EntityType with its observable type_id from
  schemas/udm/v2/entity-observable-types.json (`pending` only for an entity type the file omits),
  and its (`observable`, `type_id`) derives that entity type (ADR 0012 §4);
- that file's type_ids and captions are OCSF observable types, with names where a type_id is shared.

Never cite an OCSF attribute from memory: this check is what makes the mappings trustworthy.
Messages name mapping files, kinds and paths, never event content. Exit 1 on any problem.
"""

from __future__ import annotations

import json
import sys
from functools import cache
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
LAYER = ROOT / "data-model" / "v1"
OCSF = ROOT / ".cache" / "ocsf" / "1.10.0"

# The shared transform vocabulary (README, "Transforms"). A mapping may define more under
# `transforms:`.
TRANSFORMS = {
    "copy",
    "truthy",
    "const",
    "int",
    "int_text",
    "pid",
    "port",
    "ip",
    "lower",
    "upper",
    "basename",
    "split_user",
    "regular_file",
    "rfc3339_utc",
    "naive_utc",
    "pg_utc",
    "join_space",
}
SCHEMA = ROOT / "schemas" / "udm" / "v2" / "udm.schema.json"
# The observable type of each entity type (ADR 0012 §5): sentinel_core::udm::OBSERVABLE_TYPES
# and sentinel_udm mirror this file. An entity type absent from it has no observable type yet,
# and only such an entity type may say `type_id: pending`.
OBSERVABLE_TYPES = ROOT / "schemas" / "udm" / "v2" / "entity-observable-types.json"
PENDING = "pending"
OTHER, UNKNOWN = 99, 0


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


class ObservableTypes:
    """`schemas/udm/v2/entity-observable-types.json` and the derivation of ADR 0012 §4."""

    def __init__(self, path: Path, schema: Path) -> None:
        self.entity_types: list[str] = list(load(schema)["$defs"]["EntityType"]["enum"])
        self.rows: dict[str, dict[str, Any]] = dict(load(path)["entity_types"])

    def type_id(self, entity: str) -> int | str:
        """The entity type's observable type_id, or `pending` when it has no row."""
        row = self.rows.get(entity)
        return int(row["type_id"]) if row is not None else PENDING

    def derive(self, name: str, type_id: object) -> str | None:
        """The entity type of an observable (`name`, `type_id`), or None."""
        rows = [e for e, row in self.rows.items() if row["type_id"] == type_id]
        if len(rows) == 1:
            return rows[0]
        matches = [e for e in rows if name in self.rows[e].get("names", [])]
        return matches[0] if len(matches) == 1 else None

    def check(self, ocsf_captions: dict[int, str]) -> list[str]:
        """The table itself: known entity types, OCSF type_ids and captions, names where shared."""
        where = OBSERVABLE_TYPES.relative_to(ROOT)
        problems: list[str] = []
        for entity, row in self.rows.items():
            if entity not in self.entity_types:
                problems.append(f"{where}: `{entity}` is not a Sentinel EntityType")
            type_id = row.get("type_id")
            if not isinstance(type_id, int) or isinstance(type_id, bool):
                problems.append(f"{where}: `{entity}` type_id must be an integer")
                continue
            if ocsf_captions.get(type_id) != row.get("caption"):
                problems.append(
                    f"{where}: `{entity}` caption for observable type {type_id} "
                    "is not the OCSF caption"
                )
            sharers = [e for e, r in self.rows.items() if r.get("type_id") == type_id]
            names = row.get("names", [])
            if (len(sharers) > 1) != bool(names):
                problems.append(
                    f"{where}: `{entity}` lists names exactly when its type_id {type_id} is shared"
                )
            for other in sharers:
                if other != entity and set(names) & set(self.rows[other].get("names", [])):
                    problems.append(f"{where}: `{entity}` and `{other}` share a name")
        return problems


def ocsf_observable_captions(root: Path) -> dict[int, str]:
    """Observable type_id -> caption: the dictionary types and the objects that declare one."""
    captions: dict[int, str] = {}
    for key, value in load(root / "dictionary.json")["types"]["attributes"].items():
        if "observable" in value:
            captions[int(value["observable"])] = str(value.get("caption", key))
    for path in sorted((root / "objects").glob("*.json")):
        node = load(path)
        if "observable" in node:
            captions[int(node["observable"])] = str(node.get("caption", path.stem))
    return captions


class Ocsf:
    """Classes and objects with inheritance, includes and extensions merged.

    Each attribute carries `_profile`: the profile that adds it, or None if the class, its
    category or the base event defines it.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.dictionary: dict[str, Any] = load(root / "dictionary.json")["attributes"]
        self.objects: dict[str, list[tuple[Path, dict[str, Any]]]] = {}
        self.events: dict[str, tuple[Path, dict[str, Any], int | None]] = {}
        self.categories = {k: v for k, v in load(root / "categories.json")["attributes"].items()}
        self._scan(root, None)
        for ext in sorted((root / "extensions").iterdir()):
            if (ext / "extension.json").is_file():
                ext_uid = int(load(ext / "extension.json")["uid"])
                if (ext / "dictionary.json").is_file():
                    for key, value in load(ext / "dictionary.json")["attributes"].items():
                        self.dictionary.setdefault(key, value)
                self._scan(ext, ext_uid)
        self.by_uid: dict[int, str] = {}
        for name in self.events:
            uid = self.class_uid(name)
            if uid is not None:
                self.by_uid[uid] = name

    def _scan(self, base: Path, ext_uid: int | None) -> None:
        for path in (
            sorted((base / "objects").glob("*.json")) if (base / "objects").is_dir() else []
        ):
            node = load(path)
            self.objects.setdefault(node.get("name") or node["extends"], []).append((base, node))
        for path in sorted((base / "events").rglob("*.json")) if (base / "events").is_dir() else []:
            node = load(path)
            if "name" in node:
                self.events[node["name"]] = (base, node, ext_uid)

    def _include(self, base: Path, ref: str) -> dict[str, Any]:
        for candidate in (self.root / ref, base / ref):
            if candidate.is_file():
                return load(candidate)
        raise FileNotFoundError(ref)

    def _attributes(self, base: Path, node: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        attributes = node.get("attributes", {})
        for ref in attributes.get("$include", []):
            profile = Path(ref).stem if ref.startswith("profiles/") else None
            for key, value in self._include(base, ref).get("attributes", {}).items():
                out[key] = {**value, "_profile": profile}
        for key, value in attributes.items():
            if key != "$include":
                out[key] = {**out.get(key, {}), **value, "_profile": None}
        return out

    @cache  # noqa: B019 - one resolver per run
    def event(self, name: str) -> dict[str, dict[str, Any]]:
        base, node, _ = self.events[name]
        out = dict(self.event(node["extends"])) if node.get("extends") else {}
        for key, value in self._attributes(base, node).items():
            merged = {**out.get(key, {}), **value}
            if value["_profile"] is not None and key in out and out[key]["_profile"] is None:
                merged["_profile"] = None
            out[key] = merged
        return out

    @cache  # noqa: B019 - one resolver per run
    def obj(self, name: str) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for base, node in self.objects.get(name, []):
            parent = node.get("extends")
            if parent and parent != name:
                out.update(self.obj(parent))
            out.update(self._attributes(base, node))
        return out

    def class_uid(self, name: str) -> int | None:
        _, node, ext_uid = self.events[name]
        category = self._category(name)
        if "uid" not in node or category is None:
            return None
        cat_uid = int(self.categories[category]["uid"])
        uid = cat_uid * 1000 + int(node["uid"])
        return uid + ext_uid * 100_000 if ext_uid is not None else uid

    def _category(self, name: str) -> str | None:
        node: dict[str, Any] | None = self.events[name][1]
        while node is not None:
            if node.get("category"):
                return str(node["category"])
            parent = node.get("extends")
            if parent in self.categories:
                return str(parent)
            node = self.events[parent][1] if parent in self.events else None
        return None

    def category(self, name: str) -> tuple[int, str] | None:
        category = self._category(name)
        if category is None:
            return None
        entry = self.categories[category]
        return int(entry["uid"]), str(entry["caption"])

    def type_of(self, attr: str, local: dict[str, Any]) -> str | None:
        return local.get("type") or self.dictionary.get(attr, {}).get("type")

    def enum(self, attr: str, local: dict[str, Any]) -> dict[str, Any]:
        enum = dict(self.dictionary.get(attr, {}).get("enum", {}))
        enum.update(local.get("enum", {}))
        return enum

    def resolve(self, cls: str, path: str) -> tuple[dict[str, Any] | None, str | None, str]:
        """(attribute definition, profile of the top attribute, problem)."""
        attrs = self.event(cls)
        parts = [p.removesuffix("[]").removesuffix("[0]") for p in path.split(".")]
        profile = attrs.get(parts[0], {}).get("_profile")
        for i, part in enumerate(parts):
            if part not in attrs:
                where = ".".join(parts[:i]) or "the class"
                return None, profile, f"`{part}` is not an attribute of {where}"
            local = attrs[part]
            kind = self.type_of(part, local)
            if kind in ("object", "json_t"):
                return local, profile, ""  # free-form: unmapped, data, xattributes
            if i == len(parts) - 1:
                return {**local, "_name": part}, profile, ""
            if not kind or kind.endswith("_t"):
                return None, profile, f"`{part}` is a scalar ({kind})"
            attrs = self.obj(kind)
        return None, profile, "empty path"


def lookups_used(entry: dict[str, Any]) -> list[str]:
    transform = entry.get("transform")
    names = transform if isinstance(transform, list) else [transform] if transform else []
    return [n.split(":", 1)[1] for n in names if isinstance(n, str) and n.startswith("lookup:")]


def transforms_used(entry: dict[str, Any]) -> list[str]:
    transform = entry.get("transform")
    names = transform if isinstance(transform, list) else [transform] if transform else []
    return [n for n in names if isinstance(n, str) and not n.startswith("lookup:")]


def check_enum_values(
    ocsf: Ocsf, cls: str, to: str, table: dict[str, Any], where: str
) -> list[str]:
    """`<attr>_id` values a lookup writes must be in the OCSF enum, with their caption.

    `to` is the target path ("" for the event itself). A list `[id, caption]` or an integer is
    the value of `to` itself (an `_id` attribute). A mapping `{x_id: n, x: caption, ...}` sets
    attributes of `to` when `to` is an object, else siblings of `to`.
    """
    problems: list[str] = []
    leaf = to.rsplit(".", 1)[-1]
    parent = to.rsplit(".", 1)[0] if "." in to else ""
    into_object = to == ""
    if to:
        definition, _, _ = ocsf.resolve(cls, to)
        kind = ocsf.type_of(leaf.removesuffix("[]"), definition or {})
        into_object = bool(kind) and not str(kind).endswith("_t")
    base = to.removesuffix("[]") if into_object else parent
    for key, value in table.items():
        pairs: list[tuple[str, Any, Any]] = []
        if isinstance(value, list) and len(value) == 2 and leaf.endswith("_id"):
            pairs.append((to, value[0], value[1]))
        elif isinstance(value, int) and not isinstance(value, bool) and leaf.endswith("_id"):
            pairs.append((to, value, None))
        elif isinstance(value, dict):
            for attr, val in value.items():
                if attr.endswith("_id"):
                    target = f"{base}.{attr}" if base else attr
                    pairs.append((target, val, value.get(attr.removesuffix("_id"))))
        for target, value_id, caption in pairs:
            definition, _, problem = ocsf.resolve(cls, target)
            if definition is None:
                problems.append(f"{where}: lookup value for {target}: {problem}")
                continue
            enum = ocsf.enum(definition["_name"], definition)
            if str(value_id) not in enum:
                problems.append(
                    f"{where}: lookup `{key}` writes {target}={value_id}, not in the OCSF enum"
                )
            elif caption is not None and enum[str(value_id)].get("caption") != caption:
                problems.append(
                    f"{where}: lookup `{key}` caption for {target}={value_id} is not the OCSF caption"
                )
    return problems


def check_kind(
    ocsf: Ocsf,
    mapping: dict[str, Any],
    name: str,
    kind: dict[str, Any],
    where: str,
    *,
    types: ObservableTypes,
) -> list[str]:
    problems: list[str] = []
    spec = kind.get("class", {})
    uid = spec.get("uid")
    cls = ocsf.by_uid.get(uid)
    if cls is None:
        return [f"{where}: class_uid {uid} is not an OCSF 1.10.0 class"]
    _, node, _ = ocsf.events[cls]
    if node.get("caption") != spec.get("name"):
        problems.append(f"{where}: class {uid} is `{node.get('caption')}`")
    category = ocsf.category(cls)
    if category != (spec.get("category_uid"), spec.get("category_name")):
        problems.append(f"{where}: category of {uid} is {category}")
    attrs = ocsf.event(cls)
    activity = kind.get("activity", {})
    activities = ocsf.enum("activity_id", attrs["activity_id"])
    act_id = activity.get("id")
    if isinstance(act_id, int):
        if str(act_id) not in activities:
            problems.append(f"{where}: activity_id {act_id} is not defined for {cls}")
        elif act_id not in (OTHER, UNKNOWN) and activities[str(act_id)]["caption"] != activity.get(
            "name"
        ):
            problems.append(f"{where}: activity {act_id} is `{activities[str(act_id)]['caption']}`")
        if kind.get("type_uid") != uid * 100 + act_id:
            problems.append(f"{where}: type_uid must be {uid * 100 + act_id}")
    elif "from" not in activity:
        problems.append(f"{where}: activity needs an id, or `from` and a lookup")
    status = kind.get("status")
    statuses = ocsf.enum("status_id", attrs["status_id"])
    if isinstance(status, dict) and "id" in status and str(status["id"]) not in statuses:
        problems.append(f"{where}: status_id {status['id']} is not defined")
    profiles = set(mapping.get("profiles", []))
    lookups = mapping.get("lookups", {})
    local_transforms = set(mapping.get("transforms", {}))

    def target(path: str, label: str) -> None:
        if path == "unmapped" or path.startswith("unmapped."):
            return
        definition, profile, problem = ocsf.resolve(cls, path)
        if definition is None:
            problems.append(f"{where}: {label} `{path}`: {problem}")
        elif profile is not None and profile not in profiles:
            problems.append(
                f"{where}: `{path}` comes from the `{profile}` profile; add it to profiles"
            )

    entries = [
        *mapping.get("common", []),
        *kind.get("fields", []),
        *kind.get("extra_fields", []),
        *([activity] if "from" in activity else []),
        *([status] if isinstance(status, dict) and "from" in status else []),
    ]
    for entry in entries:
        for key in ("to", "copy_of"):
            if key in entry:
                target(str(entry[key]), key)
        for lookup in lookups_used(entry):
            if lookup not in lookups:
                problems.append(f"{where}: lookup `{lookup}` is not defined")
            elif entry.get("to", "") != "unmapped":
                to = str(entry.get("to", ""))
                problems += check_enum_values(ocsf, cls, to, lookups[lookup], where)
        if "const" in entry and "to" in entry:
            table = {"const": entry["const"]}
            problems += check_enum_values(ocsf, cls, str(entry["to"]), table, where)
        for transform in transforms_used(entry):
            if transform not in TRANSFORMS and transform not in local_transforms:
                problems.append(f"{where}: transform `{transform}` is not defined")
    for entity in [*mapping.get("entities_common", []), *kind.get("entities", [])]:
        kind_name = entity.get("entity")
        observable = str(entity.get("observable", ""))
        type_id = entity.get("type_id")
        if kind_name not in types.entity_types:
            problems.append(f"{where}: entity type `{kind_name}` is not a Sentinel EntityType")
        elif type_id != (expected := types.type_id(kind_name)):
            problems.append(f"{where}: entity `{kind_name}` must use observable type_id {expected}")
        elif type_id != PENDING and types.derive(observable, type_id) != kind_name:
            problems.append(
                f"{where}: observable `{observable}` (type_id {type_id}) does not derive entity "
                f"`{kind_name}`; add the name to {OBSERVABLE_TYPES.relative_to(ROOT)} "
                "(/contract-change)"
            )
        target(observable, "observable")
    return problems


def check_mapping(ocsf: Ocsf, types: ObservableTypes, path: Path) -> list[str]:
    rel = path.relative_to(ROOT)
    with path.open(encoding="utf-8") as handle:
        mapping = yaml.safe_load(handle)
    source = path.stem
    problems: list[str] = []
    for key, value in (
        ("format", "sentinel-mapping/v1"),
        ("source", source),
        ("input_schema", f"../sources/{source}.schema.json"),
        ("ocsf_version", "1.10.0"),
    ):
        if mapping.get(key) != value:
            problems.append(f"{rel}: `{key}` must be `{value}`")
    for key in ("product", "profiles", "time", "discriminator", "kinds"):
        if key not in mapping:
            problems.append(f"{rel}: no `{key}`")
    discriminator = mapping.get("discriminator", {})
    kinds = mapping.get("kinds", {})
    named = set((discriminator.get("kinds") or {}).values())
    if named and named != set(kinds):
        problems.append(f"{rel}: discriminator kinds and `kinds` differ")
    if discriminator.get("otherwise") != "Unsupported":
        problems.append(f"{rel}: an unknown record kind must be Unsupported")
    for name, kind in kinds.items():
        problems += check_kind(ocsf, mapping, name, kind, f"{rel} kind `{name}`", types=types)
    return problems


def main() -> int:
    if not (OCSF / "version.json").is_file():
        print(
            "check_mappings: OCSF 1.10.0 is not cached; run scripts/fetch-ocsf.sh", file=sys.stderr
        )
        return 1
    ocsf = Ocsf(OCSF)
    types = ObservableTypes(OBSERVABLE_TYPES, SCHEMA)
    mappings = sorted((LAYER / "mappings").glob("*.yaml"))
    problems: list[str] = types.check(ocsf_observable_captions(OCSF))
    for path in mappings:
        problems += check_mapping(ocsf, types, path)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        print(f"check_mappings: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    kinds = sum(len(yaml.safe_load(p.read_text(encoding="utf-8"))["kinds"]) for p in mappings)
    print(
        f"check_mappings: ok: {len(mappings)} mappings, {kinds} record kinds, every path in OCSF 1.10.0"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
