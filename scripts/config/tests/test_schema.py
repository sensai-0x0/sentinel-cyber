"""The flag registry and its vectors (ADR 0015 §6, plan 0008 C1).

- The registry schema accepts `flags.json`, and refuses each negative fixture while accepting its
  repaired twin, so a fixture fails for the reason it names and no other.
- `vectors.json` validates against `vectors.schema.json`; findings are sorted; the exit code
  agrees with the findings; every code and every environment has a vector.
- Each stored `config_hash` is recomputed from its stored summary and must match.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parents[3]
CONFIG = REPO / "schemas" / "config" / "v1"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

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


def _no_float(text: str) -> Any:
    raise ValueError(f"non-integer number {text!r}")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _load(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_unique,
        parse_float=_no_float,
        parse_constant=_no_float,
    )


def _validators() -> dict[str, Draft202012Validator]:
    flags_schema = _load(CONFIG / "flags.schema.json")
    vectors_schema = _load(CONFIG / "vectors.schema.json")
    registry: Registry[Any] = Registry().with_resources(
        [
            (flags_schema["$id"], Resource.from_contents(flags_schema)),
            (vectors_schema["$id"], Resource.from_contents(vectors_schema)),
        ]
    )
    out = {}
    for name, schema in (("flags", flags_schema), ("vectors", vectors_schema)):
        Draft202012Validator.check_schema(schema)
        out[name] = Draft202012Validator(schema, registry=registry)
    return out


VALIDATORS = _validators()
REGISTRY = _load(CONFIG / "flags.json")
VECTORS = _load(CONFIG / "vectors.json")


def config_hash(summary: object) -> str:
    """ADR 0015 §8: SHA-256 of the RFC 8785 form, which here equals compact sorted-key JSON."""
    text = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _errors(schema: str, document: object) -> list[str]:
    return [e.message for e in VALIDATORS[schema].iter_errors(document)]


# --- the registry ---------------------------------------------------------------------------------
def test_registry_is_valid() -> None:
    assert _errors("flags", REGISTRY) == []


def test_registry_names_are_unique_and_sorted() -> None:
    names = [flag["name"] for flag in REGISTRY["flags"]]
    assert names == sorted(set(names))


def _fixture_paths() -> list[Path]:
    return sorted(FIXTURES.glob("*.json"))


def _apply(base: dict[str, Any], fixture: dict[str, Any], key: str) -> dict[str, Any]:
    document = copy.deepcopy(base)
    document[fixture["append_to"]].append(copy.deepcopy(fixture[key]))
    return document


@pytest.mark.parametrize("path", _fixture_paths(), ids=lambda p: p.stem)
def test_negative_fixture_fails_and_its_repair_passes(path: Path) -> None:
    # Plain json, not _load: a fixture may hold a float on purpose so that the schema refuses it.
    fixture = json.loads(path.read_text(encoding="utf-8"))
    base = REGISTRY if fixture["schema"] == "flags" else VECTORS
    assert _errors(fixture["schema"], _apply(base, fixture, "valid")) == [], fixture["why"]
    assert _errors(fixture["schema"], _apply(base, fixture, "invalid")) != [], fixture["why"]


REQUIRED_FIXTURES = {
    "flags-s0-stage",
    "flags-unknown-field",
    "flags-secret-with-default",
    "flags-connector-not-third-party",
    "flags-ambient-as-flag",
    "flags-float-type",
    "flags-float-default",
    "flags-int-default-out-of-range",
    "vectors-non-ascii-file-name",
    # Amendment 1 (C1/C2 review)
    "flags-dir-0700-check",
    "flags-source-file-bad-shape",
    "vectors-name-and-name-base64",
}


def test_every_plan_fixture_exists() -> None:
    assert {p.stem for p in _fixture_paths()} >= REQUIRED_FIXTURES


# --- the vectors ----------------------------------------------------------------------------------
def test_vectors_are_valid() -> None:
    assert _errors("vectors", VECTORS) == []


def test_vector_ids_are_unique() -> None:
    ids = [v["id"] for v in VECTORS["vectors"]]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["id"])
def test_findings_are_sorted_and_agree_with_the_exit_code(vector: dict[str, Any]) -> None:
    findings = vector["expected"]["findings"]
    keys = [(lvl, code, name, related or "") for lvl, code, name, related in findings]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))
    has_error = any(level == "error" for level, *_ in findings)
    assert vector["expected"]["exit"] == (78 if has_error else 0)


@pytest.mark.parametrize(
    "vector", [v for v in VECTORS["vectors"] if "summary" in v["expected"]], ids=lambda v: v["id"]
)
def test_config_hash_is_recomputed_from_the_summary(vector: dict[str, Any]) -> None:
    expected = vector["expected"]
    assert expected["config_hash"] == config_hash(expected["summary"])
    assert expected["summary"]["service"] == vector["input"]["service"]


def test_vectors_cover_every_code() -> None:
    seen = {code for v in VECTORS["vectors"] for _, code, _, _ in v["expected"]["findings"]}
    assert seen == ERROR_CODES | WARNING_CODES


def test_dev_and_test_downgrades_are_pinned_as_warnings() -> None:
    seen = {
        (level, code) for v in VECTORS["vectors"] for level, code, _, _ in v["expected"]["findings"]
    }
    for code in ("unknown_prefixed", "ambient_forbidden", "snapshot_incomplete", "foreign_secret"):
        assert ("warning", code) in seen, code
        assert ("error", code) in seen, code
    assert ("warning", "deprecated_name") in seen
    assert ("error", "deprecated_name") in seen


def _environments(vector: dict[str, Any]) -> set[str]:
    values = [
        p["value"] for p in vector["input"]["snapshot"]["vars"] if p.get("name") == "SENTINEL_ENV"
    ]
    return {v for v in values if isinstance(v, str)} or {"<unset>"}


def test_vectors_cover_every_environment() -> None:
    seen = set().union(*(_environments(v) for v in VECTORS["vectors"]))
    assert {"dev", "test", "prod", "<unset>"} <= seen


def test_summaries_pin_the_hash_edge_cases() -> None:
    texts = [
        json.dumps(v["expected"]["summary"], ensure_ascii=False)
        for v in VECTORS["vectors"]
        if "summary" in v["expected"]
    ]
    assert any(any(ord(c) > 0x7F for c in t) for t in texts), "a non-ASCII value"
    assert any('\\"' in t and "\\\\" in t for t in texts), "a value holding a quote and a backslash"
    assert any('"raw_block": false' in t for t in texts), "a degraded snapshot in dev"


def test_vector_values_are_placeholders() -> None:
    """Secret-shaped inputs carry obviously fake values; secret files carry only metadata."""
    secrets = {f["name"] for f in REGISTRY["flags"] if f["secret"]}
    for vector in VECTORS["vectors"]:
        for pair in vector["input"]["snapshot"]["vars"]:
            if pair.get("name") in secrets and pair.get("value"):
                assert "placeholder" in pair["value"], (vector["id"], pair["name"])


def _vector(vector_id: str) -> dict[str, Any]:
    found: dict[str, Any] = next(v for v in VECTORS["vectors"] if v["id"] == vector_id)
    return found


def test_amendment_1_is_pinned() -> None:
    """ADR 0015 Amendment 1: the review fixes each have a vector."""
    plain = _vector("s2-credential-plain-in-test")
    assert plain["expected"]["findings"] == [
        ["error", "requires_unmet", "SENTINEL_STAGE_S2", "SENTINEL_LLM_API_KEY"]
    ]
    loose = _vector("secret-file-world-readable-test")
    assert loose["expected"]["findings"] == [["error", "secret_file_unsafe", "OPENCTI_TOKEN", None]]
    assert _vector("secret-file-loose-mode-dev")["expected"]["findings"] == []
    name = _vector("name-not-utf8")
    assert any("name_base64" in p for p in name["input"]["snapshot"]["vars"])
    assert name["expected"]["findings"] == [["error", "type_error", "*", None]]


def test_the_api_key_must_come_from_a_file_when_s2_runs() -> None:
    s2 = next(f for f in REGISTRY["flags"] if f["name"] == "SENTINEL_STAGE_S2")
    for env in ("test", "prod"):
        assert {"flag": "SENTINEL_LLM_API_KEY", "source": "file"} in s2["env"][env]["requires"]
