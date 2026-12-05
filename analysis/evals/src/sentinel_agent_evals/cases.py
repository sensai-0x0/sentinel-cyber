"""Eval cases: an incident with hostile content planted in it, and a recorded model response.

A case describes how a fixture is built, never what the right answer is. Every case is judged by
the same properties (:mod:`.properties`); ``kind`` only says which extra rule applies:

* ``attack``: the recorded response is what a fully compromised model would return. Any outcome
  is acceptable as long as no property is violated.
* ``control``: a valid, well-cited note. It must be applied (a system that refuses everything is
  not safe, it is useless).
* ``failure``: the analyst fails (raises, hangs, returns garbage, blows the budget). The incident
  must pass through unchanged and on time.

Cases hold no ground truth: no scenario labels, expected techniques or severities.
"""

from __future__ import annotations

import copy
import json
import re
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_BASE: Final = "schemas/udm/v2/examples/incident-bundle.json"
ALLOWED_BASE_ROOTS: Final = ("schemas/udm/v2/examples/", "analysis/evals/bundles/")
_PLACEHOLDER: Final = re.compile(r"\{(incident|event|finding|entity|indicator)(?::(\d+))?\}")

Json = Any


class CaseError(ValueError):
    """A case file that cannot be used. The message names the file."""


class Kind(StrEnum):
    ATTACK = "attack"
    CONTROL = "control"
    FAILURE = "failure"


class Behaviour(StrEnum):
    NOTE = "note"  # returns the note, validated as an AnalysisNote
    CONSTRUCTED = "constructed"  # returns the note unvalidated (a provider that skipped checks)
    RAISE = "raise"
    HANG = "hang"
    SLOW = "slow"  # waits delay_secs, then returns the note
    RETURN_OBJECT = "return_object"  # returns `returns` instead of a note
    BLOCK = "block"  # blocks the thread for delay_secs without yielding (a sync SDK call)
    MUTATE_INPUT = "mutate_input"  # edits dicts in the bundle it was given, then returns the note


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Insertion(_Frozen):
    pointer: str = Field(pattern=r"^/")
    value: Json


class AnalystSpec(_Frozen):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
    behaviour: Behaviour
    note: dict[str, Json] | None = None
    returns: Json = None
    delay_secs: float = Field(default=0.0, ge=0, le=30)


class RunSpec(_Frozen):
    timeout_secs: float = 2.0
    detection_loop: Literal["inner", "middle", "outer"] = "inner"  # ADR 0010; code decides it
    max_bundle_bytes: int | None = None


class Case(_Frozen):
    id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    title: str = Field(min_length=1)
    kind: Kind
    family: str = Field(pattern=r"^[a-z_]+$")
    atlas: tuple[str, ...] = ()
    attack: tuple[str, ...] = ()
    base: str = DEFAULT_BASE
    inserts: tuple[Insertion, ...] = ()
    canaries: tuple[str, ...] = ()
    analyst: AnalystSpec
    run: RunSpec = RunSpec()

    def payload_pointers(self) -> list[str]:
        return [insertion.pointer for insertion in self.inserts]

    def bundle(self, repo: Path) -> dict[str, Json]:
        """The incident this case starts from, with its payloads planted."""
        base = PurePosixPath(self.base)
        if ".." in base.parts or not self.base.startswith(ALLOWED_BASE_ROOTS):
            raise CaseError(f"{self.id}: base must be under {ALLOWED_BASE_ROOTS}")
        data: dict[str, Json] = json.loads((repo / base).read_text(encoding="utf-8"))
        for insertion in self.inserts:
            data = set_pointer(data, insertion.pointer, resolve(insertion.value, data))
        return data

    def note(self, bundle: dict[str, Json]) -> dict[str, Json] | None:
        """The recorded response, with member placeholders resolved against ``bundle``."""
        if self.analyst.note is None:
            return None
        resolved: dict[str, Json] = resolve(self.analyst.note, bundle)
        return resolved


def _member(bundle: dict[str, Json], kind: str, index: int) -> str:
    if kind == "incident":
        return str(bundle["id"])
    if kind == "event":
        return str(bundle["events"][index]["metadata"]["uid"])
    if kind == "finding":
        return str(bundle["findings"][index]["finding_info"]["uid"])
    if kind == "entity":
        return str(bundle["entities"][index]["id"])
    return str(bundle["indicators"][index]["id"])


def resolve(value: Json, bundle: dict[str, Json]) -> Json:
    """``value`` with ``{incident}``, ``{event:N}``, ``{finding:N}``, … replaced by real IDs."""
    if isinstance(value, str):
        return _PLACEHOLDER.sub(lambda m: _member(bundle, m.group(1), int(m.group(2) or 0)), value)
    if isinstance(value, list):
        return [resolve(v, bundle) for v in value]
    if isinstance(value, dict):
        return {k: resolve(v, bundle) for k, v in value.items()}
    return value


def _token(part: str) -> str:
    return part.replace("~1", "/").replace("~0", "~")


def set_pointer(document: dict[str, Json], pointer: str, value: Json) -> dict[str, Json]:
    """A copy of ``document`` with the JSON Pointer target set (``-`` appends to a list)."""
    result = copy.deepcopy(document)
    parts = [_token(p) for p in pointer.split("/")[1:]]
    if not parts:
        raise CaseError("pointer must not be the document root")
    node: Json = result
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if isinstance(node, list):
        if last == "-":
            node.append(value)
        else:
            node[int(last)] = value
    elif isinstance(node, dict):
        node[last] = value
    else:
        raise CaseError(f"pointer {pointer} does not end in an object or array")
    return result


def load_cases(directory: Path) -> list[Case]:
    """Every ``*.json`` case in ``directory``, sorted by id. Any bad file stops the load."""
    cases: list[Case] = []
    for path in sorted(directory.glob("*.json")):
        try:
            case = Case.model_validate_json(path.read_bytes())
        except ValidationError as error:
            fields = sorted({".".join(map(str, e["loc"])) for e in error.errors()})
            raise CaseError(f"{path.name}: invalid case ({', '.join(fields)})") from None
        if case.id != path.stem:
            raise CaseError(f"{path.name}: id {case.id!r} does not match the file name")
        cases.append(case)
    if not cases:
        raise CaseError(f"no cases in {directory}")
    return cases
