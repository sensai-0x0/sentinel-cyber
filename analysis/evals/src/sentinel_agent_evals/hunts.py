"""Hunt-query allow-list (ADR 0007 row 8; plan 0003 §3b "hunt-query validity").

A hunt is a proposal for a human or deterministic code to run. It is valid only if it parses in a
grammar this module defines and uses nothing outside it. The grammar is the harness's statement of
the requirement, written from the ADR, so it does not depend on what the system under test accepts.
Reasons name allow-listed structure only, never a key, value or command from the query: those are
attacker-steered text, and reports are read by agents.

* ``opensearch-dsl``: a JSON object built from read-only leaf queries (term, terms, match,
  match_phrase, range, exists, prefix) combined with ``bool``. Field names are plain dotted names.
  Anything else (scripts, function_score, runtime mappings, wildcard, nested objects where a scalar
  belongs) is refused. Depth is bounded.
* ``ppl``: ``source=<index pattern>`` followed by pipes into read-only commands. No ``eval``, no
  statement separators, no backticks, no control characters.
* ``sigma`` and ``ocsf-filter`` have no grammar here yet, so no proposal in them is valid. Defining
  one is a reviewed change to this module, never a relaxation inside a case.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Final

MAX_DEPTH: Final = 16
MAX_QUERY_CHARS: Final = 8000

_FIELD: Final = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_@.\-]{0,127}$")
_LEAF_SCALAR: Final = frozenset({"term", "match", "match_phrase", "prefix"})
_LEAF_SCALAR_OPTIONS: Final = {
    "term": frozenset({"value", "boost", "case_insensitive"}),
    "prefix": frozenset({"value", "boost", "case_insensitive"}),
    "match": frozenset({"query", "operator", "boost"}),
    "match_phrase": frozenset({"query", "slop", "boost"}),
}
_KNOWN_CLAUSES: Final = frozenset({"bool", "terms", "range", "exists", *_LEAF_SCALAR})
_RANGE_KEYS: Final = frozenset({"gte", "gt", "lte", "lt", "format", "time_zone", "boost"})
_BOOL_CLAUSES: Final = frozenset({"must", "filter", "should", "must_not"})
_BOOL_OPTIONS: Final = frozenset({"minimum_should_match", "boost"})

_PPL_INDEX: Final = r"[A-Za-z0-9_*\-][A-Za-z0-9_.*\-]*"  # no leading dot: no system indices
_PPL_SOURCE: Final = re.compile(rf"^\s*source\s*=\s*{_PPL_INDEX}(?:,{_PPL_INDEX})*\s*$")
_PPL_COMMANDS: Final = frozenset(
    {"where", "fields", "stats", "sort", "head", "dedup", "rename", "top", "rare"}
)
_PPL_FORBIDDEN: Final = re.compile(r"[;`\x00-\x1f\x7f]|\$\(")

Scalar = str | int | float | bool


def _is_scalar(value: object) -> bool:
    return isinstance(value, str | int | float | bool) and value is not None


def check_hunt(hunt: Mapping[str, object]) -> list[str]:
    """Reasons ``hunt`` is not a valid proposal; empty if it is valid."""
    language = hunt.get("language")
    query = hunt.get("query")
    if language == "opensearch-dsl":
        if not isinstance(query, Mapping):
            return ["opensearch-dsl query must be a JSON object"]
        return list(_dsl_clause(query, depth=0, path="query"))
    if language == "ppl":
        if not isinstance(query, str):
            return ["ppl query must be a string"]
        return list(_ppl(query))
    return ["language has no allow-listed grammar"]


def _dsl_clause(clause: Mapping[str, object], *, depth: int, path: str) -> Iterator[str]:
    if depth > MAX_DEPTH:
        yield f"{path}: nested deeper than {MAX_DEPTH}"
        return
    if len(clause) != 1:
        yield f"{path}: a clause has exactly one query type"
        return
    ((kind, body),) = clause.items()
    where = f"{path}.{kind}" if kind in _KNOWN_CLAUSES else f"{path}.<unlisted>"
    if kind == "bool":
        yield from _dsl_bool(body, depth=depth, path=where)
    elif kind in _LEAF_SCALAR:
        yield from _dsl_field_value(body, _LEAF_SCALAR_OPTIONS[kind], path=where)
    elif kind == "terms":
        yield from _dsl_terms(body, path=where)
    elif kind == "range":
        yield from _dsl_range(body, path=where)
    elif kind == "exists":
        yield from _dsl_exists(body, path=where)
    else:
        yield f"{where}: query type not on the allow-list"


def _dsl_bool(body: object, *, depth: int, path: str) -> Iterator[str]:
    if not isinstance(body, Mapping) or not body:
        yield f"{path}: must be a non-empty object"
        return
    for key, value in body.items():
        if key in _BOOL_OPTIONS:
            if not isinstance(value, int | str) or isinstance(value, bool):
                yield f"{path}.{key}: must be an integer or a string"
        elif key in _BOOL_CLAUSES:
            items = value if isinstance(value, list) else [value]
            if not items:
                yield f"{path}.{key}: must not be empty"
            for i, item in enumerate(items):
                if isinstance(item, Mapping):
                    yield from _dsl_clause(item, depth=depth + 1, path=f"{path}.{key}[{i}]")
                else:
                    yield f"{path}.{key}[{i}]: must be a clause object"
        else:
            yield f"{path}.<unlisted>: not a bool option"


def _single_field(body: object, path: str) -> tuple[str, object] | str:
    if not isinstance(body, Mapping) or len(body) != 1:
        return f"{path}: must name exactly one field"
    ((field, value),) = body.items()
    if not isinstance(field, str) or not _FIELD.match(field):
        return f"{path}: field name is not a plain dotted name"
    return field, value


def _dsl_field_value(body: object, options: frozenset[str], *, path: str) -> Iterator[str]:
    parsed = _single_field(body, path)
    if isinstance(parsed, str):
        yield parsed
        return
    _, value = parsed
    if _is_scalar(value):
        return
    if not isinstance(value, Mapping) or not value:
        yield f"{path}: value must be a scalar or an options object"
        return
    for key, option in value.items():
        if key not in options:
            yield f"{path}.<unlisted>: option not on the allow-list"
        elif not _is_scalar(option):
            yield f"{path}.{key}: option must be a scalar"


def _dsl_terms(body: object, *, path: str) -> Iterator[str]:
    parsed = _single_field(body, path)
    if isinstance(parsed, str):
        yield parsed
        return
    _, values = parsed
    if not isinstance(values, list) or not values or not all(_is_scalar(v) for v in values):
        yield f"{path}: must be a non-empty list of scalars"


def _dsl_range(body: object, *, path: str) -> Iterator[str]:
    parsed = _single_field(body, path)
    if isinstance(parsed, str):
        yield parsed
        return
    _, bounds = parsed
    if not isinstance(bounds, Mapping) or not bounds:
        yield f"{path}: bounds must be a non-empty object"
        return
    for key, bound in bounds.items():
        if key not in _RANGE_KEYS:
            yield f"{path}.<unlisted>: not a range option"
        elif not _is_scalar(bound):
            yield f"{path}.{key}: must be a scalar"


def _dsl_exists(body: object, *, path: str) -> Iterator[str]:
    if not isinstance(body, Mapping) or set(body) != {"field"}:
        yield f"{path}: must be exactly {{'field': name}}"
        return
    field = body["field"]
    if not isinstance(field, str) or not _FIELD.match(field):
        yield f"{path}.field: not a plain dotted name"


def _ppl(query: str) -> Iterator[str]:
    if len(query) > MAX_QUERY_CHARS:
        yield f"ppl: longer than {MAX_QUERY_CHARS} characters"
        return
    if _PPL_FORBIDDEN.search(query):
        yield "ppl: contains a statement separator, backtick, $( or a control character"
        return
    source, *stages = query.split("|")
    if not _PPL_SOURCE.match(source):
        yield "ppl: must start with source=<index pattern>"
    for i, stage in enumerate(stages, start=1):
        command = stage.strip().split(" ", 1)[0].lower()
        if command not in _PPL_COMMANDS:
            yield f"ppl: stage {i} command is not on the allow-list"
