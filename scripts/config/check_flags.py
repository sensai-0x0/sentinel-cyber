"""The `flags` gate (ADR 0015 §6.5 items 1-4): the registry, its vectors, its reads and its doc.

Usage:
  uv run python scripts/config/check_flags.py [--root DIR]

1. **Schemas.** `schemas/config/v1/flags.json` and `vectors.json` parse strictly (no duplicate
   key, no non-integer number) and validate against `flags.schema.json` and `vectors.schema.json`
   (JSON Schema 2020-12). Then what a schema cannot say:
   - registry: names unique and sorted; every `requires`, `replaced_by`, exemption and ambient
     reference resolves the right way; enum defaults and allowed values within `values`; bounds
     ordered and defaults within them; stage flags off by default everywhere;
   - vectors: ids unique; `registry_extra` adds names only; findings sorted and unique; the exit
     code agrees with them; each `config_hash` is recomputed from its summary; every code of the
     closed set and every environment has a vector.
2. **Unregistered.** Every literal shaped like a registered name in a service source tree is
   registered (or is a secret's `<NAME>_FILE`, or a prefix of a registered name).
3. **Unused and reserved.** Every `active`, `read_by: sentinel` entry is read in at least one of
   its owners' trees; a `reserved` entry is read nowhere.
4. **Reference doc.** `docs/reference/flags.md` equals what `gen_flags_doc.py` renders.

What counts as a read (item 2 and 3). A variable is read by name, so a read needs the name as a
string: Python string literals (docstrings and f-string text included), Rust string literals (raw
and byte strings included), and every name-shaped token of other text files in the trees
(TOML, YAML, JSON, shell, SQL, Dockerfiles). Comments, identifiers and Markdown are not reads:
`CONNECTOR_QUEUE` the Python constant is not the variable `CONNECTOR_QUEUE`. Pydantic settings
read names they never spell, so a class whose `model_config` sets a literal `env_prefix` reads
the prefix plus each field name in upper case, unless the field names its own `validation_alias`
or `alias` (whose literals are then the reads). A computed `env_prefix` or Python that does not
parse is a failure, never a skip.

Tests are scanned for item 2 (a test may use registered names, never unregistered ones) and for
reserved reads, but a read only in a test does not make an entry used, except for the `harness`
owner, whose code is tests. Shared libraries (`packages/`, `shared/`, `observability/`) count for
every owner. Names built at run time (`concat!`, string joins) are invisible here; the ruff and
clippy bans of plan 0008 C5 confine environment access to the two config libraries instead.

Messages name files, entries and codes, never values. Exit 0 clean, 1 on any problem.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import os
import re
import sys
import tokenize
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_flags_doc

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path("schemas/config/v1")
ENVS = ("dev", "test", "prod")
ERROR_CODES = frozenset(
    {
        "invalid_env",
        "duplicate_env",
        "snapshot_incomplete",
        "unregistered",
        "unknown_prefixed",
        "ambient_forbidden",
        "forbidden_in_env",
        "type_error",
        "forbidden_value",
        "required_missing",
        "requires_unmet",
        "url_unsafe",
        "restricted_path",
        "ca_file_unsafe",
        "secret_both_sources",
        "secret_plain_in_prod",
        "secret_file_unsafe",
        "foreign_secret",
        "deprecated_name",
        "deprecated_conflict",
        "log_level_refused",
        "synthetic_host_unlisted",
    }
)
WARNING_CODES = frozenset(
    {"env_defaulted", "insecure_dev_transport", "log_level_debug", "deprecated_alias"}
)

# Service source trees, relative to the root. Shared libraries count for every owner.
OWNER_TREES: Mapping[str, tuple[str, ...]] = {
    "sentineld": ("crates",),
    "harness": ("crates",),
    "sentinel-cti": ("threat-intel/connector",),
    "sentinel-analysis": ("analysis/agents",),
    "simulator": ("simulator/emitter",),
}
SHARED_TREES = ("packages", "shared", "observability")
SCANNED_TREES = (
    "crates",
    "packages",
    "threat-intel/connector",
    "analysis/agents",
    "simulator/emitter",
    "simulator/tests",
    "shared",
    "observability",
)
SKIPPED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "target",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "build",
        "dist",
    }
)
PYTHON = frozenset({".py", ".pyi"})
RUST = frozenset({".rs"})
TEXT = frozenset({".toml", ".yaml", ".yml", ".json", ".sh", ".sql", ".cfg", ".ini", ".env"})
TEXT_NAMES = frozenset({"Dockerfile", "Containerfile", "Makefile"})
NAME = re.compile(
    r"(?<![A-Za-z0-9_])(?:SENTINEL|OPENCTI|RABBITMQ|OPENSEARCH|CONNECTOR)_[A-Z0-9_]+(?![A-Za-z0-9_])"
)
SETTINGS_CONFIG = frozenset({"SettingsConfigDict", "ConfigDict", "dict"})
ALIAS_KEYWORDS = frozenset({"validation_alias", "alias"})


# --- strict JSON --------------------------------------------------------------------------------
class StrictJsonError(ValueError):
    """JSON that parses differently in different readers: duplicate keys, non-integer numbers."""


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_float(text: str) -> Any:  # noqa: ANN401 - json.loads hook
    raise StrictJsonError(f"non-integer number {text}")


def strict_loads(text: str) -> Any:  # noqa: ANN401 - a JSON document
    """json.loads refusing duplicate keys and any non-integer number, as Rust's serde reads it."""
    return json.loads(
        text, object_pairs_hook=_unique_keys, parse_float=_no_float, parse_constant=_no_float
    )


def config_hash(summary: object) -> str:
    """ADR 0015 §8: SHA-256 of the RFC 8785 form, which here is compact sorted-key JSON."""
    text = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- item 1: schemas ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Documents:
    """The registry and the vectors, each None when it could not be loaded or did not validate."""

    registry: dict[str, Any] | None
    vectors: dict[str, Any] | None


def _load(root: Path, name: str, problems: list[str]) -> Any:  # noqa: ANN401 - JSON
    path = CONFIG / name
    try:
        return strict_loads((root / path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        problems.append(f"{path}: cannot be read as strict JSON: {error}")
        return None


def _validate(
    validator: Draft202012Validator, document: object, path: Path, schema_name: str
) -> list[str]:
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return [
        f"{path}: does not match {schema_name} at {e.json_path}: {e.message[:200]}"
        for e in errors[:20]
    ]


def load_documents(root: Path, problems: list[str]) -> Documents:
    """Load both documents and validate them against their schemas."""
    flags_schema = _load(root, "flags.schema.json", problems)
    vectors_schema = _load(root, "vectors.schema.json", problems)
    registry = _load(root, "flags.json", problems)
    vectors = _load(root, "vectors.json", problems)
    if flags_schema is None or vectors_schema is None:
        return Documents(None, None)
    try:
        for schema in (flags_schema, vectors_schema):
            Draft202012Validator.check_schema(schema)
    except SchemaError as error:
        problems.append(f"{CONFIG}: a schema is not valid JSON Schema 2020-12: {error.message}")
        return Documents(None, None)
    resources: Registry[Any] = Registry().with_resources(
        [
            (flags_schema["$id"], Resource.from_contents(flags_schema)),
            (vectors_schema["$id"], Resource.from_contents(vectors_schema)),
        ]
    )
    out: list[dict[str, Any] | None] = []
    for document, schema, name in (
        (registry, flags_schema, "flags"),
        (vectors, vectors_schema, "vectors"),
    ):
        if document is None:
            out.append(None)
            continue
        found = _validate(
            Draft202012Validator(schema, registry=resources),
            document,
            CONFIG / f"{name}.json",
            f"{name}.schema.json",
        )
        problems.extend(found)
        out.append(None if found else document)
    return Documents(out[0], out[1])


# --- item 1: what the registry schema cannot say ------------------------------------------------
def _requirement_flag(item: object) -> str:
    if isinstance(item, str):
        return item
    return str(item.get("flag", "")) if isinstance(item, Mapping) else ""


def _enum_checks(entry: Mapping[str, Any]) -> Iterator[str]:
    values = entry.get("values", [])
    for env in ENVS:
        rule = entry["env"][env]
        if "default" in rule and rule["default"] not in values:
            yield f"{env} default is not one of its values"
        if any(v not in values for v in rule.get("allowed_values", [])):
            yield f"{env} allowed_values are not all among its values"


def _bound_checks(entry: Mapping[str, Any]) -> Iterator[str]:
    low, high = entry.get("minimum"), entry.get("maximum")
    if low is not None and high is not None and low > high:
        yield "minimum is above maximum"
    for env in ENVS:
        rule = entry["env"][env]
        for value in [rule["default"]] if "default" in rule else []:
            if (low is not None and value < low) or (high is not None and value > high):
                yield f"{env} default is outside the entry's bounds"


def _stage_checks(entry: Mapping[str, Any]) -> Iterator[str]:
    name = entry["name"]
    if name.startswith("SENTINEL_STAGE_") and name.removeprefix("SENTINEL_STAGE_") != entry.get(
        "stage"
    ):
        yield "a stage flag's stage must match its name"
    if name.startswith("SENTINEL_STAGE_"):
        for env in ENVS:
            if entry["env"][env].get("default") != "off":
                yield f"stage flags default to off in every environment ({env} does not)"


def _reference_checks(entry: Mapping[str, Any], by_name: Mapping[str, Any]) -> Iterator[str]:
    for env in ENVS:
        for item in entry["env"][env].get("requires", []):
            target = _requirement_flag(item)
            if target not in by_name:
                yield f"{env} requires {target}, which is not registered"
            elif target == entry["name"]:
                yield f"{env} requires itself"
            elif isinstance(item, Mapping) and "not_values" in item:
                other = by_name[target]
                if other["type"] == "enum" and any(
                    v not in other.get("values", []) for v in item["not_values"]
                ):
                    yield f"{env} requires {target} not_values outside its values"
    if "replaced_by" in entry:
        replacement = by_name.get(entry["replaced_by"])
        if replacement is None or replacement.get("status") == "deprecated":
            yield f"replaced_by {entry['replaced_by']} is not a registered non-deprecated entry"
        elif replacement["type"] != entry["type"]:
            yield f"replaced_by {entry['replaced_by']} has another type"


def registry_problems(
    registry: Mapping[str, Any], label: str = str(CONFIG / "flags.json")
) -> list[str]:
    """Cross-entry rules of the registry."""
    flags: list[Mapping[str, Any]] = registry["flags"]
    names = [f["name"] for f in flags]
    problems: list[str] = []
    if len(set(names)) != len(names):
        problems.append(f"{label}: duplicate flag names")
    if names != sorted(names):
        problems.append(f"{label}: flags must be sorted by name")
    by_name = {f["name"]: f for f in flags}
    for entry in flags:
        found = [*_reference_checks(entry, by_name), *_bound_checks(entry), *_stage_checks(entry)]
        if entry["type"] == "enum":
            found += _enum_checks(entry)
        problems += [f"{label}: {entry['name']}: {p}" for p in found]
    for exemption in registry.get("exemptions", []):
        if exemption["flag"] not in by_name:
            problems.append(f"{label}: exemption {exemption['id']} names an unregistered flag")
    ambient = registry["ambient"]
    for name in ambient["exact"] + ambient["any_case"]:
        if name.upper() in {n.upper() for n in names}:
            problems.append(f"{label}: ambient {name} is a registered flag")
    for prefix in ambient["prefixes"]:
        problems += [
            f"{label}: ambient prefix {prefix} covers registered {n}"
            for n in names
            if n.startswith(prefix)
        ]
    return problems


# --- item 1: what the vectors schema cannot say -------------------------------------------------
def _finding_key(finding: Sequence[Any]) -> tuple[str, str, str, str]:
    level, code, name, related = finding
    return (level, code, name, related or "")


def _vector_problems(vector: Mapping[str, Any], names: frozenset[str]) -> Iterator[str]:
    findings = vector["expected"]["findings"]
    keys = [_finding_key(f) for f in findings]
    if keys != sorted(keys) or len(set(keys)) != len(keys):
        yield "findings must be sorted by (level, code, name, related) and unique"
    has_error = any(f[0] == "error" for f in findings)
    if vector["expected"]["exit"] != (78 if has_error else 0):
        yield "exit must be 78 when a finding is an error and 0 otherwise"
    expected = vector["expected"]
    if "summary" in expected:
        if expected["config_hash"] != config_hash(expected["summary"]):
            yield "config_hash is not the SHA-256 of the canonical summary"
        if expected["summary"]["service"] != vector["input"]["service"]:
            yield "summary.service is not input.service"
    for entry in vector["input"].get("registry_extra", []):
        if entry["name"] in names:
            yield f"registry_extra redefines registered {entry['name']}"


def _environments(vector: Mapping[str, Any]) -> set[str]:
    values = {
        p.get("value", "")
        for p in vector["input"]["snapshot"]["vars"]
        if p["name"] == "SENTINEL_ENV"
    }
    return values or {"<unset>"}


def vectors_problems(
    vectors: Mapping[str, Any],
    registry: Mapping[str, Any],
    label: str = str(CONFIG / "vectors.json"),
) -> list[str]:
    """Per-vector consistency, hashes and coverage of every code and environment."""
    names = frozenset(f["name"] for f in registry["flags"])
    problems: list[str] = []
    ids = [v["id"] for v in vectors["vectors"]]
    problems += [
        f"{label}: duplicate vector id {i}" for i in sorted({i for i in ids if ids.count(i) > 1})
    ]
    for vector in vectors["vectors"]:
        problems += [f"{label}: {vector['id']}: {p}" for p in _vector_problems(vector, names)]
    seen = {f[1] for v in vectors["vectors"] for f in v["expected"]["findings"]}
    problems += [
        f"{label}: no vector covers {code}" for code in sorted((ERROR_CODES | WARNING_CODES) - seen)
    ]
    environments = set().union(*(_environments(v) for v in vectors["vectors"]))
    problems += [
        f"{label}: no vector covers environment {env}"
        for env in ("dev", "test", "prod", "<unset>")
        if env not in environments
    ]
    return problems


# --- items 2 and 3: reads in the source trees ---------------------------------------------------
@dataclass(frozen=True)
class Read:
    """One name-shaped string in a scanned file."""

    name: str
    path: str  # relative to the root, POSIX


class ScanError(ValueError):
    """A file whose reads cannot be determined, so the gate fails rather than skips it."""


def _python_strings(text: str) -> Iterator[str]:
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    for token in tokens:
        if token.type in {tokenize.STRING, tokenize.FSTRING_MIDDLE}:
            yield token.string


def _module_alias_names(tree: ast.Module) -> set[str]:
    """Module-level names bound to a call that sets an alias, e.g. `_F = Field(alias=...)`."""
    out: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and _sets_alias(node.value):
            out |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return out


def _sets_alias(value: ast.expr | None) -> bool:
    return isinstance(value, ast.Call) and any(k.arg in ALIAS_KEYWORDS for k in value.keywords)


def _env_prefix(cls: ast.ClassDef) -> str | None:
    for node in cls.body:
        if not (
            isinstance(node, ast.Assign | ast.AnnAssign)
            and any(
                isinstance(t, ast.Name) and t.id == "model_config"
                for t in (node.targets if isinstance(node, ast.Assign) else [node.target])
            )
            and isinstance(node.value, ast.Call)
        ):
            continue
        for keyword in node.value.keywords:
            if keyword.arg == "env_prefix":
                if isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                    return keyword.value.value
                raise ScanError(f"line {cls.lineno}: env_prefix is not a string literal")
    return None


def _pydantic_names(tree: ast.Module) -> Iterator[str]:
    aliased = _module_alias_names(tree)
    for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        prefix = _env_prefix(cls)
        if prefix is None:
            continue
        for node in cls.body:
            if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name):
                continue
            field = node.target.id
            if field == "model_config" or "ClassVar" in ast.unparse(node.annotation):
                continue
            if _sets_alias(node.value) or (
                isinstance(node.value, ast.Name) and node.value.id in aliased
            ):
                continue
            yield prefix + field.upper()


def _python_reads(text: str) -> Iterator[str]:
    try:
        tree = ast.parse(text)
        strings = list(_python_strings(text))
    except (SyntaxError, tokenize.TokenError, ValueError) as error:
        raise ScanError(f"does not parse: {error}") from None
    for string in strings:
        yield from NAME.findall(string)
    yield from _pydantic_names(tree)


def _rust_strings(text: str) -> Iterator[str]:  # noqa: PLR0912 - one small lexer
    """String literals of Rust source, skipping comments, char literals and lifetimes."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            i = text.find("\n", i)
            i = n if i < 0 else i
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif raw := re.match(r"b?r(#*)\"", text[i : i + 300]):
            hashes = raw.group(1)
            start = i + raw.end()
            end = text.find('"' + hashes, start)
            end = n if end < 0 else end
            yield text[start:end]
            i = end + 1 + len(hashes)
        elif c == '"' or (c == "b" and text.startswith('b"', i)):
            i += 2 if c == "b" else 1
            start = i
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            yield text[start:i]
            i += 1
        elif c == "'":
            if text.startswith("\\", i + 1):
                close = text.find("'", i + 2)
                i = n if close < 0 else close + 1
            elif i + 2 < n and text[i + 2] == "'":
                i += 3
            else:
                i += 1  # a lifetime or a label
        elif c.isalnum() or c == "_":
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
        else:
            i += 1


def _reads(rel: PurePosixPath, text: str) -> Iterator[str]:
    if rel.suffix in PYTHON:
        yield from _python_reads(text)
    elif rel.suffix in RUST:
        for string in _rust_strings(text):
            yield from NAME.findall(string)
    else:
        yield from NAME.findall(text)


def _scanned(rel: PurePosixPath) -> bool:
    return rel.suffix in PYTHON | RUST | TEXT or rel.name in TEXT_NAMES


def scan(root: Path, problems: list[str]) -> list[Read]:
    """Every name-shaped read in the scanned trees, in path order."""
    out: list[Read] = []
    for tree in SCANNED_TREES:
        base = root / tree
        if not base.is_dir():
            continue
        for directory, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
            for file in sorted(files):
                rel = PurePosixPath((Path(directory) / file).relative_to(root).as_posix())
                if not _scanned(rel):
                    continue
                try:
                    text = (root / rel).read_text(encoding="utf-8")
                    out += [Read(name, str(rel)) for name in _reads(rel, text)]
                except (OSError, UnicodeDecodeError, ScanError) as error:
                    problems.append(f"{rel}: cannot be scanned for flag reads: {error}")
    return out


def _under(path: str, trees: Sequence[str]) -> bool:
    return any(path == t or path.startswith(t + "/") for t in trees)


def _is_test(path: str) -> bool:
    parts = PurePosixPath(path).parts
    name = parts[-1]
    return (
        any(p in {"tests", "test"} for p in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def _resolve(name: str, registry: Mapping[str, Any]) -> str | None:
    """The registered entry a read names: itself, or the secret whose _FILE form it is."""
    entries = {f["name"]: f for f in registry["flags"]}
    if name in entries:
        return name
    base = name.removesuffix("_FILE")
    if base != name and base in entries and entries[base]["secret"]:
        return base
    return None


def read_problems(reads: Sequence[Read], registry: Mapping[str, Any]) -> list[str]:
    """Items 2 and 3 over the scanned reads."""
    names = [f["name"] for f in registry["flags"]]
    problems: list[str] = []
    used: dict[str, set[str]] = {}
    for read in reads:
        entry = _resolve(read.name, registry)
        if entry is None:
            if read.name.endswith("_") and any(n.startswith(read.name) for n in names):
                continue  # a prefix, e.g. a pydantic env_prefix
            problems.append(f"{read.path}: {read.name} is unregistered: add it to flags.json")
            continue
        used.setdefault(entry, set()).add(read.path)
    for entry in registry["flags"]:
        paths = used.get(entry["name"], set())
        if entry["status"] == "reserved" and paths:
            problems += [
                f"{p}: {entry['name']} is reserved, so no code may read it yet:"
                " make it active in flags.json"
                for p in sorted(paths)
            ]
        if entry["status"] != "active" or entry.get("read_by", "sentinel") != "sentinel":
            continue
        if not any(_counts_for(p, entry["owners"]) for p in paths):
            problems.append(
                f"{CONFIG / 'flags.json'}: {entry['name']} is active but unused by its owners"
                f" ({', '.join(entry['owners'])}): mark it reserved or remove it"
            )
    return problems


def _counts_for(path: str, owners: Sequence[str]) -> bool:
    if _under(path, SHARED_TREES):
        return not _is_test(path)
    for owner in owners:
        if _under(path, OWNER_TREES[owner]) and (owner == "harness" or not _is_test(path)):
            return True
    return False


# --- the gate -----------------------------------------------------------------------------------
def check(root: Path) -> list[str]:
    """Every problem in the tree at `root`; empty when the gate passes."""
    problems: list[str] = []
    docs = load_documents(root, problems)
    if docs.registry is not None:
        problems += registry_problems(docs.registry)
        if docs.vectors is not None:
            problems += vectors_problems(docs.vectors, docs.registry)
        problems += read_problems(scan(root, problems), docs.registry)
        doc = root / gen_flags_doc.DOC
        current = doc.read_text(encoding="utf-8") if doc.is_file() else None
        if current != gen_flags_doc.render(docs.registry):
            problems.append(
                f"{gen_flags_doc.DOC}: stale or missing: run"
                " `uv run python scripts/config/gen_flags_doc.py`"
            )
    return problems


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description="The flags gate (ADR 0015 §6.5 items 1-4).")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    problems = check(args.root)
    for problem in problems:
        sys.stderr.write(problem + "\n")
    if problems:
        sys.stderr.write(f"flags: {len(problems)} problem(s)\n")
        return 1
    sys.stdout.write("flags: registry, vectors, reads and doc are consistent\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
