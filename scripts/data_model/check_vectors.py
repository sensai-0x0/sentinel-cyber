#!/usr/bin/env python3
"""Check the source normalisation layer, `data-model/v1/` (plan 0006).

Usage:
  python3 -I scripts/data_model/check_vectors.py

Checks, for every source:
- it has an input contract (`sources/<source>.schema.json`), a mapping
  (`mappings/<source>.yaml`) and vectors (`vectors/<source>/`), with at least one realistic case,
  one edge case, one Malformed case and one Unsupported case;
- every `<case>.input.json` is a RawRecord CloudEvent for that source, under 1 MiB, with a
  `<case>.expect.json` beside it;
- every event case and every Unsupported case validates against the input contract (an
  Unsupported record is well formed, its kind is just not mapped), and every Malformed case
  does not;
- the Oversized case, which is never committed, can be built from a realistic case: padded past
  the normaliser's record limit, it still validates, so only its size dead-letters it.

Stdlib only, with a small validator for the JSON Schema 2020-12 subset the contracts use. An
unknown keyword is an error, so a contract never relies on a keyword this script ignores.

Messages name files, schema locations and keywords, never the content of a record: vectors
hold hostile text by design. Exit 1 if anything is wrong.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
LAYER = ROOT / "data-model" / "v1"
MAX_VECTOR_BYTES = 1 << 20
# sentinel_normalise::Registry::DEFAULT_MAX_RECORD_BYTES (4 MiB).
MAX_RECORD_BYTES = 4 << 20
TYPE_PREFIX = "com.github.sensai-0x0.sentinel.raw."
LOG_ID = re.compile(r"^log--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DEAD_LETTER_KINDS = {"Malformed", "Unsupported", "Oversized"}
# The ADR 0006 namespace (scripts/synthetic/udm_ids.py, whose parity tests pin it). Copied, not
# imported: this gate runs under `python3 -I` with no project on the path.
ID_NAMESPACE = uuid.UUID("3319c3fd-aef2-48eb-aabd-2815186ad8d4")
INDEX_DATE = re.compile(r"^\d{4}\.\d{2}\.\d{2}$")

ANNOTATIONS = {"$schema", "$id", "$comment", "title", "description", "examples", "default"}
SUPPORTED = {
    "$ref",
    "$defs",
    "type",
    "enum",
    "const",
    "required",
    "properties",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "minProperties",
    "maxProperties",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
}


class SchemaError(Exception):
    """The contract itself uses something this validator does not support."""


# --- validator ---------------------------------------------------------------------------------
def _is_type(value: Any, name: str) -> bool:
    match name:
        case "null":
            return value is None
        case "boolean":
            return isinstance(value, bool)
        case "object":
            return isinstance(value, dict)
        case "array":
            return isinstance(value, list)
        case "string":
            return isinstance(value, str)
        case "integer":
            if isinstance(value, bool):
                return False
            return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
        case "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
    raise SchemaError(f"unknown type {name!r}")


def _equal(a: Any, b: Any) -> bool:
    """JSON equality: 1 == 1.0, but true != 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


class Validator:
    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        self._patterns: dict[str, re.Pattern[str]] = {}

    def _resolve(self, ref: str) -> tuple[dict[str, Any], str]:
        if not ref.startswith("#/"):
            raise SchemaError(f"only local $ref is supported: {ref!r}")
        node: Any = self.root
        for part in ref[2:].split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node, ref[1:]

    def errors(self, value: Any, schema: Any, where: str = "") -> Iterator[str]:
        """Yield `<schema location>: <keyword>` for each failed keyword. Never a value."""
        if schema is True:
            return
        if schema is False:
            yield f"{where or '/'}: false"
            return
        unknown = set(schema) - SUPPORTED - ANNOTATIONS
        if unknown:
            raise SchemaError(f"unsupported keywords {sorted(unknown)} at {where or '/'}")
        if "$ref" in schema:
            target, location = self._resolve(schema["$ref"])
            yield from self.errors(value, target, location)
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_is_type(value, n) for n in names):
                yield f"{where}/type"
                return
        if "enum" in schema and not any(_equal(value, e) for e in schema["enum"]):
            yield f"{where}/enum"
        if "const" in schema and not _equal(value, schema["const"]):
            yield f"{where}/const"
        if isinstance(value, str):
            yield from self._string(value, schema, where)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                yield f"{where}/minimum"
            if "maximum" in schema and value > schema["maximum"]:
                yield f"{where}/maximum"
        if isinstance(value, dict):
            yield from self._object(value, schema, where)
        if isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                yield f"{where}/minItems"
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                yield f"{where}/maxItems"
            if "items" in schema:
                for item in value:
                    yield from self.errors(item, schema["items"], f"{where}/items")
        yield from self._combinators(value, schema, where)

    def _string(self, value: str, schema: dict[str, Any], where: str) -> Iterator[str]:
        if "minLength" in schema and len(value) < schema["minLength"]:
            yield f"{where}/minLength"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            yield f"{where}/maxLength"
        if "pattern" in schema:
            pattern = self._patterns.setdefault(schema["pattern"], re.compile(schema["pattern"]))
            if not pattern.search(value):
                yield f"{where}/pattern"

    def _object(self, value: dict[str, Any], schema: dict[str, Any], where: str) -> Iterator[str]:
        for name in schema.get("required", []):
            if name not in value:
                yield f"{where}/required/{name}"
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            yield f"{where}/minProperties"
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            yield f"{where}/maxProperties"
        properties = schema.get("properties", {})
        for name, sub in properties.items():
            if name in value:
                yield from self.errors(value[name], sub, f"{where}/properties/{name}")
        extra = schema.get("additionalProperties", True)
        if extra is not True:
            for name in value:
                if name not in properties:
                    # The key is attacker-controlled: name the keyword, not the key.
                    yield from self.errors(value[name], extra, f"{where}/additionalProperties")

    def _combinators(self, value: Any, schema: dict[str, Any], where: str) -> Iterator[str]:
        for i, sub in enumerate(schema.get("allOf", [])):
            yield from self.errors(value, sub, f"{where}/allOf/{i}")
        if "anyOf" in schema and not any(self.ok(value, s) for s in schema["anyOf"]):
            yield f"{where}/anyOf"
        if "oneOf" in schema and sum(self.ok(value, s) for s in schema["oneOf"]) != 1:
            yield f"{where}/oneOf"
        if "not" in schema and self.ok(value, schema["not"]):
            yield f"{where}/not"
        if "if" in schema:
            branch = "then" if self.ok(value, schema["if"]) else "else"
            if branch in schema:
                yield from self.errors(value, schema[branch], f"{where}/{branch}")

    def ok(self, value: Any, schema: Any) -> bool:
        return next(self.errors(value, schema), None) is None


# --- the layer ---------------------------------------------------------------------------------
def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def check_schema_header(source: str, schema: dict[str, Any]) -> Iterator[str]:
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        yield "$schema is not JSON Schema 2020-12"
    if not str(schema.get("$id", "")).endswith(f"/data-model/v1/sources/{source}.schema.json"):
        yield "$id does not name this file"
    if not str(schema.get("title", "")).startswith(f"{source}: "):
        yield "title does not start with the source type"
    if not schema.get("description"):
        yield "no description"


def check_mapping(source: str, path: Path) -> Iterator[str]:
    """The mapping's header, read as text (YAML needs a parser this script does not have)."""
    if not path.is_file():
        yield "missing mapping"
        return
    text = path.read_text(encoding="utf-8")
    for key, value in (
        ("format", "sentinel-mapping/v1"),
        ("source", source),
        ("input_schema", f"../sources/{source}.schema.json"),
        ("ocsf_version", "1.10.0"),
    ):
        if not re.search(rf"^{key}: {re.escape(value)}\s*$", text, re.MULTILINE):
            yield f"mapping header lacks `{key}: {value}`"


def check_envelope(source: str, event: Any) -> Iterator[str]:
    if not isinstance(event, dict):
        yield "not a JSON object"
        return
    expected = {
        "specversion": "1.0",
        "type": f"{TYPE_PREFIX}{source}.v2",
        "datacontenttype": "application/json",
        "sentinelorigin": "synthetic",
        "sentinelsourcetype": source,
    }
    for key, value in expected.items():
        if event.get(key) != value:
            yield f"envelope `{key}` is not `{value}`"
    if not isinstance(event.get("id"), str) or not LOG_ID.match(event["id"]):
        yield "envelope `id` is not a log id"
    for key in ("source", "subject", "time"):
        if not isinstance(event.get(key), str) or not event[key]:
            yield f"envelope `{key}` is missing or empty"
    allowed = set(expected) | {
        "id",
        "source",
        "subject",
        "time",
        "traceparent",
        "dataschema",
        "data",
    }
    yield from check_lineage(source, event)
    if set(event) - allowed:
        yield "envelope has attributes a RawRecord does not allow"
    if not isinstance(event.get("data"), dict):
        yield "`data` is not a JSON object"


def log_id(index: str, document_id: str) -> str:
    return f"log--{uuid.uuid5(ID_NAMESPACE, f'log:{index}/{document_id}')}"


def check_lineage(source: str, event: dict[str, Any]) -> Iterator[str]:
    """Plan 0006 decision 5: `subject` is `<index>/<document id>` and `id` derives from both.

    The index is `logs-<source type>-YYYY.MM.DD`, dated by the record's UTC `time`.
    """
    subject, time = event.get("subject"), event.get("time")
    if not isinstance(subject, str) or not isinstance(time, str):
        return
    index, slash, document_id = subject.partition("/")
    if not slash or not document_id:
        yield "envelope `subject` is not `<index>/<document id>`"
        return
    prefix = f"logs-{source}-"
    date = index.removeprefix(prefix)
    if not index.startswith(prefix) or not INDEX_DATE.match(date):
        yield f"envelope `subject` index is not `{prefix}YYYY.MM.DD`"
    elif date != time[:10].replace("-", "."):
        yield "envelope `subject` index date is not the date of `time`"
    if event.get("id") != log_id(index, document_id):
        yield "envelope `id` is not log_id(index, document id) from `subject`"


def check_expect(expect: Any) -> tuple[str | None, list[str]]:
    """The expected outcome: `event`, a dead-letter kind, or None with problems."""
    if not isinstance(expect, dict):
        return None, ["expect is not a JSON object"]
    match expect.get("outcome"):
        case "event":
            ocsf = expect.get("ocsf")
            if ocsf != "TODO-part-2" and not (isinstance(ocsf, dict) and "class_uid" in ocsf):
                return None, ["an event expect needs `ocsf`: an OCSF event or TODO-part-2"]
            return "event", []
        case "dead_letter":
            kind = expect.get("kind")
            if kind not in DEAD_LETTER_KINDS:
                return None, [
                    "a dead_letter expect needs `kind`: Malformed, Unsupported or Oversized"
                ]
            if kind == "Oversized":
                return None, ["an Oversized case is built in a test, never committed"]
            return kind, []
    return None, ["expect `outcome` is not `event` or `dead_letter`"]


def oversized(event: dict[str, Any]) -> dict[str, Any]:
    """A realistic record padded past the record limit with an unknown field."""
    padded = json.loads(json.dumps(event))
    padded["data"]["x_padding"] = "A" * (MAX_RECORD_BYTES + 1)
    return padded


def check_source(source: str) -> tuple[list[str], dict[str, int]]:
    problems: list[str] = []
    counts = {"realistic": 0, "edge": 0, "Malformed": 0, "Unsupported": 0}
    schema_path = LAYER / "sources" / f"{source}.schema.json"
    schema = load_json(schema_path)
    problems += [
        f"{schema_path.relative_to(ROOT)}: {p}" for p in check_schema_header(source, schema)
    ]
    mapping = LAYER / "mappings" / f"{source}.yaml"
    problems += [f"{mapping.relative_to(ROOT)}: {p}" for p in check_mapping(source, mapping)]
    validator = Validator(schema)
    directory = LAYER / "vectors" / source
    inputs = sorted(directory.glob("*.input.json")) if directory.is_dir() else []
    first_realistic: dict[str, Any] | None = None
    for path in inputs:
        rel = path.relative_to(ROOT)
        case = path.name.removesuffix(".input.json")
        if path.stat().st_size > MAX_VECTOR_BYTES:
            problems.append(f"{rel}: over 1 MiB; build large cases in a test")
            continue
        event = load_json(path)
        envelope_problems = list(check_envelope(source, event))
        problems += [f"{rel}: {p}" for p in envelope_problems]
        expect_path = directory / f"{case}.expect.json"
        if not expect_path.is_file():
            problems.append(f"{rel}: no {expect_path.name}")
            continue
        outcome, expect_problems = check_expect(load_json(expect_path))
        problems += [f"{expect_path.relative_to(ROOT)}: {p}" for p in expect_problems]
        if outcome is None or envelope_problems:
            continue
        edge = case.startswith("edge-")
        counts["edge" if edge else "realistic"] += 1
        if outcome in counts:
            counts[outcome] += 1
        if not edge and outcome != "event":
            problems.append(f"{rel}: a realistic case must expect an event")
        failures = list(validator.errors(event["data"], schema))
        if outcome == "Malformed" and not failures:
            problems.append(f"{rel}: expected Malformed, but `data` validates against the contract")
        if outcome in ("event", "Unsupported") and failures:
            where = ", ".join(sorted(set(failures))[:3])
            problems.append(f"{rel}: expected {outcome}, but `data` fails the contract at {where}")
        if not edge and first_realistic is None:
            first_realistic = event
    for path in sorted(directory.glob("*.expect.json")) if directory.is_dir() else []:
        if not (directory / path.name.replace(".expect.json", ".input.json")).is_file():
            problems.append(f"{path.relative_to(ROOT)}: no matching input")
    for kind, least in (("realistic", 1), ("edge", 1), ("Malformed", 1), ("Unsupported", 1)):
        if counts[kind] < least:
            problems.append(f"data-model/v1/vectors/{source}: no {kind} case")
    if first_realistic is not None:
        padded = oversized(first_realistic)
        if len(json.dumps(padded).encode()) <= MAX_RECORD_BYTES:
            problems.append(f"data-model/v1/vectors/{source}: oversized case is not over the limit")
        if not validator.ok(padded["data"], schema):
            problems.append(f"data-model/v1/vectors/{source}: padded case fails the contract")
    return problems, counts


def main() -> int:
    sources = sorted(
        p.name.removesuffix(".schema.json") for p in (LAYER / "sources").glob("*.schema.json")
    )
    problems: list[str] = []
    if not sources:
        problems.append("data-model/v1/sources: no input contracts")
    for directory in ("mappings", "vectors"):
        for path in sorted((LAYER / directory).iterdir()) if (LAYER / directory).is_dir() else []:
            name = path.name.removesuffix(".yaml")
            if name not in sources:
                problems.append(f"{path.relative_to(ROOT)}: no input contract for this source")
    totals = {"realistic": 0, "edge": 0, "Malformed": 0, "Unsupported": 0}
    for source in sources:
        try:
            found, counts = check_source(source)
        except SchemaError as error:
            found, counts = [f"data-model/v1/sources/{source}.schema.json: {error}"], {}
        except (OSError, json.JSONDecodeError) as error:
            # A JSON error can quote the input: report its position only.
            position = f"line {error.lineno}" if isinstance(error, json.JSONDecodeError) else "read"
            found, counts = [f"data-model/v1/vectors/{source}: unreadable file ({position})"], {}
        problems += found
        for key, value in counts.items():
            totals[key] += value
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        print(f"check_vectors: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print(
        f"check_vectors: ok: {len(sources)} sources; {totals['realistic']} realistic and "
        f"{totals['edge']} edge vectors ({totals['Malformed']} Malformed, "
        f"{totals['Unsupported']} Unsupported); every source has a schema, a mapping and vectors"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
