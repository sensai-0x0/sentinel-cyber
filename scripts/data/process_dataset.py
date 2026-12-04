#!/usr/bin/env python3
"""Redact labels and targets from data files, check them against the base, report inconsistencies.

A dataset is passed along (to the pipeline, a replay, another team) only after three things:

1. **Redact.** Label material is removed: scenario IDs and names, labels, expected outcomes,
   ground-truth documents and references, planted-indicator markers. Telemetry is kept as it is.
   Keys match in any spelling (case, separators, Unicode width, controls, zero-width, bidi and
   other invisible characters; see `canon`), and a label stem anywhere in a key counts
   (`attack_scenario_id`, `is_red_team`; see LABEL_*). The bare words `scenario`, `malicious` and
   `verdict` are also ordinary telemetry in some sources (a proxy's or an intel feed's own
   verdict); they are treated as labels and removed, failing closed, except inside source-native
   content (`data`, `raw_data`, `unmapped`) where the record's own source input contract
   declares that property at that path, and only if that content matches the contract.
   Strings are checked too, after dropping invisible characters (Cc, Cf, Mn, Me): a scenario ID
   or catalogue name in any case, with any separator or none at all; a label key written as
   `key=value`, `"key":` or `<key>` (quotes may be escaped, `\\"`, `&quot;`, `\\u0022`, or
   doubled); or a strong label stem (`groundtruth`, `scenario...`, `verdict`, and `expected` or a
   strong label word such as `is malicious` or `injected by` where a word starts) in any syntax
   (a Python repr, XML, prose) redacts the whole string.
   A string that is a JSON document is parsed and redacted field by field; one that starts like
   JSON but does not parse, or names a key twice in one object, is redacted whole (a record
   that names a key twice is rejected). Fail-closed cost: ordinary text such as
   `Expected: 3` or `scenario 4 passed` is redacted too, and a hostile record can blank its own
   evidence (`cmd.exe /c echo verdict > x`): a risk to detection fidelity for real exports (see
   `reports/data/README.md`).
   Known limits, not detected: label text that is encoded inside a value (base64, e.g. a
   PowerShell `-enc` argument, or URL-encoded beyond `%2D`/`%5F`), reversed or otherwise
   transformed text, a weak or bare label key followed by neither `:` nor `=`
   (`malicious true`, `label 7`), and homoglyphs from other scripts. `data_base64` that decodes
   to binary or to text holding NUL (UTF-16) is rejected as uncheckable.
2. **Normalise time.** Every Sentinel-owned timestamp becomes RFC 3339 UTC with a `Z` (the
   CloudEvents `time`, the OCSF `time_dt`). An offset is converted. A timestamp without a zone
   is never guessed: the record is rejected. Source-native timestamps inside `data` are left as
   the source wrote them (normalisation is the code under test), and any that are not RFC 3339
   UTC are reported so the normaliser's per-source conversion can be checked against them.
3. **Check the base.** One base for every event type, from the canonical model
   (`schemas/udm/v2`):
   - raw records are CloudEvents 1.0 `RawRecord`s, and their `data` must match the source's
     input contract in `data-model/v1/sources/<source>.schema.json`;
   - normalised events are OCSF 1.10.0 `base_event` (Sentinel profile): `type_uid` is
     `class_uid * 100 + activity_id`, `category_uid` is the class's category (an extension
     class such as 201004 carries the extension in its high digits), and `time` equals `time_dt`.

Every difference goes into `reports/data/schema-inconsistency-<UTC time>.md`, created new (a
`-<n>` suffix if the name is taken; never through a symlink, never replacing a file). The report
holds codes, counts, field paths, canonical class and source names and line numbers, never a field
value: event content is hostile and may carry label material.

The tool never reads a ground-truth path: every input, the catalogue, each source contract file
and every output path is refused if it is, resolves into or is the same file as ground truth.
Files under a directory argument that are symlinks, or resolve outside it, are skipped and
counted.

    uv run python scripts/data/process_dataset.py INPUT... [--out DIR] [--report-dir DIR] [--strict]

Inputs are `.ndjson`/`.jsonl` files (one JSON object per line), `.json` files (an object or an
array, at most 4 MiB) or directories of them. Without `--out` the files are only checked. With it,
each input is written (to a temp file, then linked into place) under its path relative to the
cwd, or, outside the cwd, `<directory argument name>/<path under it>`; an input whose name is unsafe
to print is written as `input-<n>.ndjson`. `--out` may not be or lie inside an input directory, no
output may be an input, no two inputs may write the same file, and no existing file is ever
replaced (use a new or empty `--out`). Exit status: 0 clean, 1 records rejected, files skipped,
no records read or (without `--out`) label material found, 2 usage error (or the report could not
be written).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import errno
import html
import importlib
import json
import math
import os
import re
import sys
import tempfile
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from jsonschema import Draft202012Validator, FormatChecker

from sentinel_udm.primitives import SOURCE_TYPE_MAX_LEN

try:  # PyYAML is optional: without it the catalogue is read by a strict line parser.
    _yaml: Any = importlib.import_module("yaml")
except ImportError:  # pragma: no cover - depends on the environment
    _yaml = None

# `format` is an annotation unless a checker asserts it: without one `2026-02-30T00:00:00Z` passes
# the Timestamp pattern. `date-time` is checked through rfc3339-validator (a jsonschema extra);
# `uri` and `uri-reference` (CloudEvents `dataschema` and `source`) by the RFC 3986 checks below,
# as no URI package is in the lock. The checker is this tool's own copy: jsonschema's is shared.
FORMAT_CHECKER = FormatChecker(formats=())
FORMAT_CHECKER.checkers.update(Draft202012Validator.FORMAT_CHECKER.checkers)
# Checked at start-up: a missing one fails closed.
REQUIRED_FORMATS = frozenset({"date-time", "uri", "uri-reference"})

# RFC 3986: only unreserved, reserved and percent-encoded characters; a scheme is a letter then
# letters, digits, `+`, `-` or `.`; a relative reference has no `:` in its first segment; `[`/`]`
# only around an IP literal host. Linear regexes (the alternatives never overlap).
_URI_CHARS = re.compile(r"\A(?:[A-Za-z0-9._~:/?#@!$&'()*+,;=\[\]-]|%[0-9A-Fa-f]{2})*\Z", re.ASCII)
_URI_SCHEME = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*:", re.ASCII)
_URI_IP_LITERAL = re.compile(
    r"\A(?:[A-Za-z][A-Za-z0-9+.-]*:)?//(?:[^/?#@\[\]]*@)?\[[0-9A-Fa-f:.vV]+\](?::[0-9]*)?"
    r"(?:[/?#][^\[\]]*)?\Z",
    re.ASCII,
)


@FORMAT_CHECKER.checks("uri-reference")
def is_uri_reference(value: object) -> bool:
    """An RFC 3986 URI-reference (a URI or a relative reference). Non-strings conform."""
    if not isinstance(value, str):
        return True
    if not _URI_CHARS.match(value) or value.count("#") > 1:
        return False
    if ("[" in value or "]" in value) and not _URI_IP_LITERAL.match(value):
        return False
    if _URI_SCHEME.match(value):
        return True
    first = re.split(r"[/?#]", value, maxsplit=1)[0]
    return ":" not in first


@FORMAT_CHECKER.checks("uri")
def is_uri(value: object) -> bool:
    """An RFC 3986 URI: a URI-reference with a scheme. Non-strings conform."""
    if not isinstance(value, str):
        return True
    return is_uri_reference(value) and bool(_URI_SCHEME.match(value))


# Raw JSON values are attacker-controlled and untyped by nature (python.md allows Any for them).
Json = Any

ROOT = Path(__file__).resolve().parents[2]
CANONICAL = ROOT / "schemas" / "udm" / "v2" / "udm.schema.json"
SOURCE_SCHEMAS = ROOT / "data-model" / "v1" / "sources"
SCENARIO_CATALOGUE = ROOT / "simulator" / "config" / "scenarios.yaml"
DEFAULT_REPORT_DIR = ROOT / "reports" / "data"
# Where a restricted ground-truth volume may be mounted in a checkout. Directories under these
# whose name reads as ground truth (any spelling) are restricted; the tool only stats them.
RESTRICTED_ROOTS = (ROOT / "data", ROOT / "simulator" / "data")

DATA_SUFFIXES = (".ndjson", ".jsonl", ".json")
MAX_LINE_BYTES = 4 * 1024 * 1024  # the normaliser's record limit (sentinel-normalise)
MAX_LOCATIONS = 5
# A `.json` document is read and parsed whole, and parsed JSON takes up to ~26x its size in Python
# objects (small dicts and strings). At the record limit that is ~100 MiB, the same worst case as
# one NDJSON line; the old 64 MiB bound let one file take ~1.7 GB. A larger dataset goes in NDJSON,
# which is read one line at a time. Refused above this size, before it is read.
MAX_JSON_BYTES = MAX_LINE_BYTES
SKIP_CHUNK_BYTES = 1024 * 1024
MAX_FINDINGS = 1000  # distinct report rows per table; the rest are counted in an overflow row
MAX_REPORT_SUFFIX = 1000  # `<name>-<n>.md` tried when the report's name is taken
# The report is created, never opened: an existing file or a symlink at its name is left alone.
REPORT_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

# --- label material ---------------------------------------------------------------------------
# Keys are compared in canonical form (`canon`): NFKC, case-folded, accents, zero-width, bidi and
# other format characters dropped, then everything but letters and digits dropped. So
# `scenarioId`, `Scenario ID`, `scenario.id` and `scen<ZWSP>ario_id` are all `scenarioid`. A
# dotted key (`attack.labels.scenario_id`, a flattened OCSF `unmapped` key) is also checked part
# by part. Rules, on the canonical form of the whole key and of each part:
#   - strong: contains scenario, groundtruth or verdict anywhere (`attackscenarioid`,
#     `emulationscenario`, `threatverdict`); starts with expected, planted, redteam or isredteam;
#     has `red` `team` as words anywhere (`is_red_team`, `opRedTeam`; words split at separators
#     and case changes, so `sharedTeam`, `securedTeamId` and `credTeam` stay telemetry); or is one
#     of LABEL_WORDS, with or without a plural `s` (`attacklabels`). Removed everywhere.
#   - weak: exactly `scenario`, `malicious` or `verdict`. These words are also ordinary telemetry
#     in some sources (a proxy's or an intel feed's own `malicious` flag or `verdict`, a workflow
#     tool's `scenario`). Decision (L4): they are labels everywhere, failing closed, EXCEPT inside
#     source-native content (`data`, `data_base64`, OCSF `raw_data` and `unmapped`) when the input
#     contract of the record's own source (`data-model/v1/sources/<sentinelsourcetype>`, for an
#     event its `metadata.log_provider`) declares that property at that path (`Telemetry`): the
#     contract is the reviewed statement that the source emits it as telemetry there. In free
#     text a weak word is exempt if that source's contract declares it anywhere. No contract
#     declares one today.
#   - a namespaced key (`sentinel`, `simulator`, `sim` or `x` followed by a weak or strong key,
#     e.g. `sentinelscenario`, `x-scenario-id`) is always strong.
# Known limit: homoglyphs from other scripts (a Cyrillic es for a Latin c) are not folded.
LABEL_PREFIXES = ("expected", "planted", "redteam", "isredteam")
LABEL_INFIXES = ("scenario", "groundtruth", "verdict")
# Words a key is split into (`red_team`, `opRedTeam`), and the stem matched only at a word start.
KEY_WORD_BREAK = re.compile(r"[^0-9A-Za-z]+|(?<=[a-z0-9])(?=[A-Z])")
LABEL_WORD_STEMS = ("redteam",)
LABEL_WORDS = frozenset(
    {
        "gtlabel",
        "benignref",
        "benignrefs",
        "ismalicious",
        "isbenign",
        "attacklabel",
        "maliciousindicator",
        "injectedby",
        "truelabel",
    }
)
WEAK_LABEL_WORDS = frozenset({"scenario", "malicious", "verdict"})
LABEL_NAMESPACES = ("sentinel", "simulator", "sim", "x")
# Code points that render as nothing yet count as letters (Hangul fillers).
_INVISIBLE_LETTERS = dict.fromkeys((0x115F, 0x1160, 0x3164, 0xFFA0))
NOT_ALNUM = re.compile(r"[^0-9a-z]+", re.ASCII)
KEY_PARTS = re.compile(r"[./:\\]")
# Characters that render as nothing are dropped before a value is matched (`fold_value`): every
# control (Cc), format character (Cf: soft hyphen, zero-width, bidi controls, BOM, tag characters,
# U+061C), combining mark (Mn, Me), the braille blank and the Hangul fillers.
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Mn", "Me"})
_INVISIBLE_EXTRA = frozenset({0x2800, 0x115F, 0x1160, 0x3164, 0xFFA0})
# Every dash reads as `-`: hyphens, en/em dashes, minus signs, small and full-width hyphens.
# `_` is read as `-` too.
_DASHES: dict[int, int | None] = {
    **dict.fromkeys((*range(0x2010, 0x2016), 0x02D7, 0x2043, 0x2212, 0x2E3A, 0x2E3B), ord("-")),
    **dict.fromkeys((0xFE58, 0xFE63, 0xFF0D), ord("-")),
    ord("_"): ord("-"),
}
# Percent-encoded `-` and `_` (after case folding).
_PERCENT_DASHES = ("%2d", "%5f")
# NFKC can make text far longer: U+FDFA is one code point and 18 after NFKC, so a 4 MiB record of
# it folds to ~70 MiB (and peaked at 1.6 GB when folded per character). Running prose in any
# script grows at most about 3 times through NFKC, case folding and NFKD (a Hangul syllable becomes
# three jamo, a Vietnamese letter a base and two marks), but a string made only of compatibility
# characters grows more: squared katakana (U+3315) about 6 times. A string that grows past 4 times
# its length plus 64 code points (room for a ligature or a U+FDFA inside a sentence) is refused,
# and its record with it (`record-normalisation-expansion`, N3): that fails closed on such strings.
# Path names are not bounded this way (`path_canon`), so a hostile file name cannot stop the run.
MAX_FOLD_GROWTH = 4
FOLD_GROWTH_SLACK = 64
# A translate table remembers at most this many code points (there are 1.1 million).
FOLD_TABLE_CACHE = 65_536


class _FoldTable(dict[int, int | None]):
    """A `str.translate` table worked out per code point on first use (`rule`), so folding is one
    C-level pass with no per-character Python objects."""

    def __init__(self, rule: Callable[[int], int | None]) -> None:
        super().__init__()
        self._rule = rule

    def __missing__(self, code: int) -> int | None:
        value = self._rule(code)
        if len(self) < FOLD_TABLE_CACHE:
            self[code] = value
        return value


# The label keys Sentinel knows by name: fixed vocabulary, used when reporting a redaction.
LABEL_KEYS = frozenset(
    {
        "scenario",
        "scenario_id",
        "scenario_ids",
        "scenario_name",
        "scenario_ref",
        "scenario_refs",
        "scenario_kind",
        "ground_truth",
        "groundtruth",
        "ground_truth_ref",
        "ground_truth_refs",
        "gt_label",
        "expected_incidents",
        "expected_incident",
        "expected_outcome",
        "expected_outcomes",
        "expected_severity",
        "expected_techniques",
        "expected_verdict",
        "benign_refs",
        "is_malicious",
        "malicious",
        "is_benign",
        "attack_label",
        "verdict_label",
        "planted",
        "planted_indicator",
        "malicious_indicator",
        "injected_by",
        "red_team",
        "true_label",
    }
)
# CloudEvents extensions Sentinel defines. Any other `sentinel*` extension is not in the contract
# and could carry a label, so it is removed.
SENTINEL_EXTENSIONS = frozenset({"sentinelorigin", "sentinelsourcetype"})
# Envelope-level `label`/`labels` are labels; inside `data` they are ordinary telemetry (Azure tags,
# Kubernetes labels) and stay. Canonical forms.
ENVELOPE_LABEL_KEYS = frozenset({"label", "labels"})
# Where source-native content lives, by record kind (top-level keys, canonical forms).
SOURCE_CONTENT = {
    "raw": frozenset({"data", "database64"}),
    "event": frozenset({"rawdata", "unmapped"}),
}
# OCSF `metadata.labels` entries that mark a label rather than describe the event: `key:value` or
# `key=value` (or a bare word) whose canonical key starts with one of these words, so a word
# suffix (`scenario_id=`, `expected_severity:`) matches too, or is a label key by the rules above.
LABEL_ENTRY_KEY = re.compile(r"^([^:=]*)[:=]")
LABEL_ENTRY_JOIN = re.compile(r"[,;|]")
# A key-like token inside free text (`is_malicious=true`, `{"expected_severity":...}` after a
# syslog prefix, `--verdict-label:x`). Matched on the folded string (see `fold_value`), so case,
# width and invisible characters do not hide it. A string holding a label key is redacted whole.
# A token starts only where the previous character cannot extend it: without the lookbehind, a
# long run of token characters is re-scanned from every position (quadratic, a ReDoS).
# Quotes may be escaped (`\"`, any depth) or doubled (CSV `""`); entities and `\u0022` are
# unescaped first (`unescape_quotes`).
KEY_IN_TEXT = re.compile(r"(?<![a-z0-9_.-])([a-z0-9_.-]+)(?:\\*[\"'])*\s*[:=]", re.ASCII)
# A quote behind backslashes (`\"`, `\\\"`) or written as a JSON `\u` escape. A run of
# backslashes is matched only from its first one, and possessively: otherwise a long run is
# re-scanned from every position (quadratic, a ReDoS).
ESCAPED_QUOTE = re.compile(r"(?<!\\)\\++(?:([\"'])|u00(22|27))", re.ASCII)
# An XML or HTML tag name in free text (`<GroundTruth>1</GroundTruth>`): checked like a key.
TAG_IN_TEXT = re.compile(r"<\s*/?\s*([a-z0-9_.:-]+)", re.ASCII)
# Strong label stems looked for in the letters-and-digits-only free text (`squash`), so any syntax
# around a key (`{'ground truth': 1}`, `Expected outcome: x`) does not hide it: `groundtruth`
# anywhere, `scenario` followed by anything, `expected` at the start of a word (not `unexpected`),
# and the weak `verdict` anywhere unless the source contract declares it.
STEMS_ANYWHERE = re.compile(r"groundtruth|scenario[0-9a-z]", re.ASCII)
# Strong label words looked for the same way, but only where a word starts (`is malicious`,
# `gt label`, `injected by`; not `this malicious`), and `expected` (not `unexpected`). Every
# position is found (a lookahead), so one match cannot hide an overlapping one.
WORD_START_STEMS = ("expected", *sorted(LABEL_WORDS))
WORD_START_STEM = re.compile(f"(?=({'|'.join(WORD_START_STEMS)}))", re.ASCII)
# A string that starts like a JSON (or Python repr) object or array of strings: `{"`, `{'`, `{}`,
# `[{`, `[[`, `["`, `['`, `[]`. If it does not parse it is replaced whole (fail closed). A braced
# GUID (`{213AD3D6-...}`), a script block or a `[INFO]` prefix does not start like one; it is
# checked as free text.
JSON_LIKE = re.compile(r"""\A(?:\{\s*["'}]|\[\s*[\[{"'\]])""")
# Characters before an embedded JSON document that do not stop it being one.
JSON_LEAD = "\ufeff \t\r\n"
LABEL_ENTRY_WORDS = (
    "scenario",
    "groundtruth",
    "label",
    "expected",
    "planted",
    "malicious",
    "benign",
    "verdict",
)
# Dict entries (`{"key": "scenario", "value": ...}`): the fields that name the label.
LABEL_ENTRY_NAME_FIELDS = frozenset({"key", "name", "k", "label", "tag"})
SCENARIO_ID = re.compile(
    r"scn--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII
)
# The same ID on the letters-and-digits-only string (`squash`), so no separator hides it: spaces,
# one dash, dots, slashes or none at all (`scn  1234abcd 5678 ...`, `scn1234abcd5678...`).
SCENARIO_ID_SQUASHED = re.compile(r"scn[0-9a-f]{32}", re.ASCII)
REDACTED = "[redacted]"
# A Scenario document (ground truth) is dropped whole. Canonical forms.
GROUND_TRUTH_SHAPE = frozenset({"expectedincidents", "benignrefs"})

# --- the base ----------------------------------------------------------------------------------
CLOUDEVENTS_CONTEXT = frozenset(
    {
        "specversion",
        "id",
        "source",
        "type",
        "time",
        "subject",
        "datacontenttype",
        "dataschema",
        "data",
        "data_base64",
        "traceparent",
        "tracestate",
    }
)
# The source type is input and names a file (`<source>.schema.json`): SourceType's 64-byte bound
# (`maxLength` in the canonical schema) keeps it far below a path component's 255 bytes.
RAW_TYPE = re.compile(
    rf"^com\.github\.sensai-0x0\.sentinel\.raw\.([a-z0-9-]{{1,{SOURCE_TYPE_MAX_LEN}}})\.v2$",
    re.ASCII,
)
RAW_TYPE_ANY_LENGTH = re.compile(
    r"^com\.github\.sensai-0x0\.sentinel\.raw\.[a-z0-9-]+\.v2$", re.ASCII
)
# CloudEvents 1.0 extension names: lower-case alphanumerics.
EXTENSION_NAME = re.compile(r"^[a-z0-9]{1,20}$", re.ASCII)
SOURCE_TYPE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$", re.ASCII)  # the canonical SourceType
# Every pattern is ASCII-only: `\d` would also match other scripts' digits, which the parsers
# downstream reject (one hostile record must never abort the run).
RFC3339 = re.compile(
    r"^(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})[Tt](?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?P<fraction>\.[0-9]+)?(?P<zone>[Zz]|[+-][0-9]{2}:[0-9]{2})?$",
    re.ASCII,
)
UTC_Z = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$", re.ASCII
)
DATETIME_LIKE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}", re.ASCII)
SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_@$.-]{1,64}$", re.ASCII)
CATALOGUE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{3,}$", re.ASCII)
CATALOGUE_ITEM = re.compile(
    r"^\s*-\s*(?:\{\s*)?name:\s*(?P<quote>[\"']?)(?P<name>[a-z0-9][a-z0-9-]{3,})(?P=quote)"
    r"\s*(?:[,}].*)?$",
    re.ASCII,
)
SAFE_NAME = re.compile(r"^[A-Za-z0-9_@+=,.-]{1,128}$", re.ASCII)  # one part of an input name
# Nesting deeper than this is not telemetry; it is rejected before any recursive walk.
MAX_DEPTH = 128


class UsageError(Exception):
    """Bad arguments or an input this tool must not read."""


class CatalogueError(Exception):
    """The scenario catalogue cannot be used; the message says why and never quotes it."""


class RecordError(Exception):
    """A record this tool cannot handle safely. `code` is the finding; no input text is kept."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class DuplicateKeyError(RecordError):
    """A JSON object names a key twice. Readers disagree on which value wins (Python and
    serde_json keep the last, others the first or refuse), so a label can hide behind the value
    this tool checks: the record is refused, or an embedded document is redacted whole (N1)."""

    def __init__(self) -> None:
        super().__init__("record-duplicate-key")


@dataclass(frozen=True, slots=True)
class Bad:
    """A line that did not parse to a value (`code` is the finding)."""

    code: str


# Errors a hostile record can provoke anywhere in the checks. Each becomes a
# `record-internal-error` finding (fail open for visibility) and the run goes on. The exception
# text is never reported: it can quote the input. MemoryError and KeyboardInterrupt still stop it.
INTERNAL_ERRORS: tuple[type[Exception], ...] = (
    ArithmeticError,
    AttributeError,
    LookupError,
    RecursionError,
    TypeError,
    UnicodeError,
    ValueError,
)


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: str  # "error" (record rejected), "inconsistency" (kept, reported), "fixed"
    kind: str  # raw | event | ground-truth | unknown
    source: str
    path: str


@dataclass
class Report:
    files: list[str] = field(default_factory=list)
    read: int = 0
    written: int = 0
    rejected: int = 0
    dropped_ground_truth: int = 0
    by_kind: Counter[str] = field(default_factory=Counter)
    findings: Counter[Finding] = field(default_factory=Counter)
    locations: dict[Finding, list[str]] = field(default_factory=lambda: defaultdict(list))
    redactions: Counter[tuple[str, str]] = field(default_factory=Counter)
    schemas_missing: Counter[str] = field(default_factory=Counter)  # names: never printed
    # Beyond MAX_FINDINGS distinct rows, occurrences are counted here (one overflow row each).
    findings_overflow: int = 0
    catalogue_names: int | None = None  # scenario names checked, or None: catalogue not read
    skipped: int = 0  # files in an input directory that are symlinks or resolve outside it
    redactions_overflow: int = 0

    def add(self, finding: Finding, where: str) -> None:
        if finding not in self.findings and len(self.findings) >= MAX_FINDINGS:
            self.findings_overflow += 1
            return
        self.findings[finding] += 1
        if len(self.locations[finding]) < MAX_LOCATIONS:
            self.locations[finding].append(where)

    def add_redaction(self, what: str, path: str) -> None:
        key = (what, path)
        if key not in self.redactions and len(self.redactions) >= MAX_FINDINGS:
            self.redactions_overflow += 1
            return
        self.redactions[key] += 1

    def missing_schema(self, name: str) -> None:
        if name in self.schemas_missing or len(self.schemas_missing) < MAX_FINDINGS:
            self.schemas_missing[name] += 1
        else:
            self.schemas_missing[""] += 1  # one bucket for the rest; names are never printed

    @property
    def redaction_count(self) -> int:
        return sum(self.redactions.values()) + self.redactions_overflow

    @property
    def errors(self) -> int:
        return sum(n for f, n in self.findings.items() if f.severity == "error")


# --- helpers -----------------------------------------------------------------------------------
class Paths:
    """Renders a JSON path for the report.

    Keys are input, so a segment is printed only if it is a name the base itself declares: a
    property of the canonical schema, of a source input contract, a CloudEvents attribute or a
    label key from this tool's own vocabulary (a dotted key, such as an OCSF `unmapped` key,
    counts if every part does). Anything else, and anything that matches a label value, is `?`.
    Array indices collapse to `[]`. A walk renders each level once (`child`), so a hit deep in a
    record costs one segment, not its whole path (L4).
    """

    def __init__(self, known: frozenset[str], is_label_value: Callable[[str], bool]) -> None:
        self._known = known
        self._is_label_value = is_label_value

    def printable(self, part: str) -> bool:
        return (
            bool(SAFE_SEGMENT.match(part))
            and (part in self._known or all(p in self._known for p in part.split(".")))
            and not self._is_label_value(part)
        )

    def child(self, prefix: str, part: str | int) -> str:
        """The rendered path `prefix` ("" for the root) one level down."""
        if isinstance(part, int):
            return f"{prefix}[]"
        if self.printable(str(part)):
            return f"{prefix}.{part}" if prefix else str(part)
        return f"{prefix}.?" if prefix else "?"

    def prefix(self, parts: Iterable[str | int]) -> str:
        out = ""
        for part in parts:
            out = self.child(out, part)
        return out

    @staticmethod
    def show(prefix: str) -> str:
        return prefix or "(root)"

    def __call__(self, parts: Iterable[str | int]) -> str:
        return self.show(self.prefix(parts))


def known_keys(canonical: Json, contracts: Iterable[Json]) -> frozenset[str]:
    """Key names the report may print (see `Paths`)."""
    keys = schema_keys(canonical) | set(CLOUDEVENTS_CONTEXT) | SENTINEL_EXTENSIONS | LABEL_KEYS
    for contract in contracts:
        keys |= schema_keys(contract)
    return frozenset(keys)


def load_contracts(source_dir: Path, restricted: Restricted | None) -> dict[str, Json]:
    """Every source input contract, by source type. Each file is refused, resolved, if it is or
    lies under ground truth (a symlink or a hard link in an ordinary directory, L3): UsageError."""
    contracts: dict[str, Json] = {}
    for path in sorted(source_dir.glob("*.schema.json")):
        refuse_restricted(path, restricted)
        contracts[path.name.removesuffix(".schema.json")] = json.loads(
            path.read_text(encoding="utf-8")
        )
    return contracts


def canon_parts(name: str) -> tuple[str, ...]:
    """A key as canonical parts: a dotted key (`winlog.event_data`) is several."""
    parts = (canon(part) for part in KEY_PARTS.split(unicodedata.normalize("NFKC", name)))
    return tuple(part for part in parts if part)


def relative_parts(path: list[str | int]) -> tuple[str, ...]:
    """A path under the source content (`data`, `raw_data`, ...) as canonical parts; array
    indices are dropped, like `items` in a schema."""
    return tuple(piece for part in path[1:] if isinstance(part, str) for piece in canon_parts(part))


# Keywords whose subschemas describe the same instance location (`properties` adds a level).
SCHEMA_IN_PLACE = (
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "items",
    "prefixItems",
    "contains",
    "additionalProperties",
    "unevaluatedProperties",
    "unevaluatedItems",
)
MAX_TELEMETRY_PATHS = 100_000  # a recursive `$ref` stops expanding here


@dataclass(frozen=True, slots=True)
class Telemetry:
    """What one source's input contract declares as its telemetry, in canonical form: the
    property paths under the source content, and their last names (for free text)."""

    paths: frozenset[tuple[str, ...]] = frozenset()
    names: frozenset[str] = frozenset()

    @classmethod
    def of(cls, contract: Json) -> Telemetry:
        paths: set[tuple[str, ...]] = set()
        _declared(contract, contract, (), paths, set())
        return cls(frozenset(paths), frozenset(path[-1] for path in paths))


def _declared(
    node: Json,
    root: Json,
    prefix: tuple[str, ...],
    out: set[tuple[str, ...]],
    seen: set[tuple[str, tuple[str, ...]]],
) -> None:
    if isinstance(node, list):
        for child in node:
            _declared(child, root, prefix, out, seen)
        return
    if not isinstance(node, dict) or len(out) > MAX_TELEMETRY_PATHS or len(prefix) > MAX_DEPTH:
        return
    properties = node.get("properties")
    if isinstance(properties, dict):
        for name, child in properties.items():
            here = (*prefix, *canon_parts(name))
            if here != prefix:
                out.add(here)
            _declared(child, root, here, out, seen)
    for keyword in SCHEMA_IN_PLACE:
        if keyword in node:
            _declared(node[keyword], root, prefix, out, seen)
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/") and (ref, prefix) not in seen:
        seen.add((ref, prefix))
        target: Json = root
        for escaped in ref[2:].split("/"):
            token = escaped.replace("~1", "/").replace("~0", "~")
            target = target.get(token) if isinstance(target, dict) else None
        _declared(target, root, prefix, out, seen)


def canon(name: str) -> str:
    """The canonical form of a key: NFKC, case-folded, letters and digits only (see LABEL_*)."""
    return decompose(name).translate(_CANON)


def path_canon(part: str) -> str:
    """`canon` for one path part, without the per-record growth bound: the file system already
    bounds a part (NAME_MAX, 255 bytes), so a hostile name cannot stop the run (review 6 F1)."""
    decomposed = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", part).casefold())
    return decomposed.translate(_CANON)


def label_rule(key: str) -> str | None:
    """ "strong", "weak" or None for one canonical key (see LABEL_*)."""
    if key in WEAK_LABEL_WORDS:
        return "weak"
    if (
        key in LABEL_WORDS
        or (key.endswith("s") and key[:-1] in LABEL_WORDS)
        or key.startswith(LABEL_PREFIXES)
        or any(infix in key for infix in LABEL_INFIXES)
    ):
        return "strong"
    for namespace in LABEL_NAMESPACES:
        if key.startswith(namespace) and label_rule(key[len(namespace) :]):
            return "strong"
    return None


def label_key(name: str) -> str | None:
    """ "strong", "weak" or None for a key: the whole key and each dotted part."""
    found: str | None = None
    for part in {name, *KEY_PARTS.split(unicodedata.normalize("NFKC", name))}:
        rule = label_rule(canon(part))
        if rule == "strong" or stem_at_word_start(part):
            return "strong"
        found = found or rule
    return found


def stem_at_word_start(name: str) -> bool:
    """Whether a LABEL_WORD_STEMS stem starts at a word of the key (see KEY_WORD_BREAK)."""
    pieces: list[str] = []
    starts: set[int] = set()
    length = 0
    for word in KEY_WORD_BREAK.split(unicodedata.normalize("NFKC", name)):
        piece = canon(word)
        if piece:
            starts.add(length)
            pieces.append(piece)
            length += len(piece)
    joined = "".join(pieces)
    for stem in LABEL_WORD_STEMS:
        at = joined.find(stem)
        while at != -1:
            if at in starts:
                return True
            at = joined.find(stem, at + 1)
    return False


def is_metadata_labels(path: list[str | int], name: str) -> bool:
    """`metadata.labels` in any case or spelling (`Metadata.Labels`)."""
    parent = path[-1] if path else None
    return isinstance(parent, str) and canon(parent) == "metadata" and canon(name) == "labels"


def label_entry(entry: Json) -> bool:
    """Whether one `metadata.labels` entry is label material (see LABEL_ENTRY_*). An entry that
    joins several (`team:soc,ground_truth=1`) is label material if any of them is."""
    if isinstance(entry, str):
        return any(_label_entry_part(part) for part in LABEL_ENTRY_JOIN.split(entry))
    if isinstance(entry, dict):
        return any(
            label_key(name) is not None
            or (canon(name) in LABEL_ENTRY_NAME_FIELDS and label_entry(value))
            for name, value in entry.items()
        )
    return False


def _label_entry_part(part: str) -> bool:
    match = LABEL_ENTRY_KEY.match(part)
    key = canon(match.group(1) if match else part)
    return bool(key) and (
        key == "gt" or key.startswith(LABEL_ENTRY_WORDS) or label_rule(key) is not None
    )


def schema_keys(node: Json) -> set[str]:
    """Every property name a JSON Schema declares (`properties` and `required`), recursively."""
    keys: set[str] = set()
    if isinstance(node, dict):
        for name, child in node.items():
            if name == "properties" and isinstance(child, dict):
                keys.update(child)
            elif name == "required" and isinstance(child, list):
                keys.update(x for x in child if isinstance(x, str))
            keys |= schema_keys(child)
    elif isinstance(node, list):
        for child in node:
            keys |= schema_keys(child)
    return keys


def canonical_classes(node: Json) -> frozenset[int]:
    """The OCSF classes the canonical schema defines: every `const`/`enum` integer of a
    `class_uid` property. The report names a class only if it is one of these."""
    found: set[int] = set()
    if isinstance(node, dict):
        for name, child in node.items():
            if name == "class_uid" and isinstance(child, dict):
                values = [child.get("const"), *(child.get("enum") or [])]
                found.update(v for v in values if type(v) is int)
            found |= canonical_classes(child)
    elif isinstance(node, list):
        for child in node:
            found |= canonical_classes(child)
    return frozenset(found)


def catalogue_names(path: Path) -> tuple[str, ...]:
    """Scenario names from the public catalogue. A name inside telemetry is a label leak.

    Raises CatalogueError if the catalogue cannot be read, does not parse, or lists no valid
    name: without the names, label values would pass unseen (fail closed, L2). Parsed with
    `yaml.safe_load` when PyYAML is installed, else with a strict line parser that refuses any
    `scenarios` entry it cannot read.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise CatalogueError("cannot be read") from None
    names = _catalogue_yaml(text) if _yaml is not None else _catalogue_strict(text)
    if not names:
        raise CatalogueError("lists no scenario names")
    return names


def _catalogue_yaml(text: str) -> tuple[str, ...]:
    try:
        document = _yaml.safe_load(text)
    except _yaml.YAMLError:
        raise CatalogueError("is not valid YAML") from None
    items = document.get("scenarios") if isinstance(document, dict) else None
    if not isinstance(items, list):
        raise CatalogueError("has no `scenarios` list")
    names: list[str] = []
    for item in items:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not CATALOGUE_NAME.match(name):
            raise CatalogueError("has a scenario without a valid name")
        names.append(name)
    return tuple(names)


def _catalogue_strict(text: str) -> tuple[str, ...]:
    """The catalogue's own shape only: a top-level `scenarios:` list of `- { name: ... }` or
    `- name: ...` items. Any list item it cannot read is an error, never a skip."""
    names: list[str] = []
    seen = in_list = False
    for line in text.splitlines():
        content = line.split("#", 1)[0].rstrip()
        if not content:
            continue
        if not content[0].isspace() and not content.startswith("-"):
            in_list = content == "scenarios:"
            seen = seen or in_list
            continue
        if in_list and content.lstrip().startswith("-"):
            match = CATALOGUE_ITEM.match(content)
            if match is None:
                raise CatalogueError("has a scenario entry the strict parser cannot read")
            names.append(match["name"])
    if not seen:
        raise CatalogueError("has no `scenarios` list")
    return tuple(names)


def to_utc(text: str) -> tuple[str | None, str]:
    """Convert an RFC 3339 timestamp to UTC `Z`. Returns (converted, status).

    status: "utc" (already canonical), "offset" (converted), "no-zone", "malformed".
    The fraction is kept to at most 6 digits (the canonical Timestamp allows 1-6).
    """
    match = RFC3339.match(text)
    if not match:
        return None, "malformed"
    zone = match["zone"]
    if zone is None:
        return None, "no-zone"
    fraction = (match["fraction"] or "")[:7]
    try:
        # Parsed even when already UTC: `2026-02-30`, hour 24 or a leap second are malformed.
        moment = datetime.fromisoformat(f"{match['date']}T{match['clock']}{zone.upper()}")
        converted = moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S") + fraction + "Z"
    except (ValueError, OverflowError):
        return None, "malformed"
    if UTC_Z.match(text):
        return text, "utc"
    return converted, "offset"


def classify_native_time(text: str) -> str | None:
    """How a source-native timestamp differs from RFC 3339 UTC, or None if it does not."""
    if UTC_Z.match(text):
        return None
    match = RFC3339.match(text)
    if match is None:
        return "data-time-nonstandard"  # e.g. "2026-12-01 09:00:00.000 UTC"
    if match["zone"] is None:
        return "data-time-no-zone"
    return "data-time-offset" if match["zone"] not in {"Z", "z"} else "data-time-nonstandard"


# --- redaction ---------------------------------------------------------------------------------
def invisible(char: str) -> bool:
    """Whether a character renders as nothing (see _INVISIBLE_*)."""
    return unicodedata.category(char) in _INVISIBLE_CATEGORIES or ord(char) in _INVISIBLE_EXTRA


def _folded_as(invisible_as: int | None) -> Callable[[int], int | None]:
    def rule(code: int) -> int | None:
        return invisible_as if invisible(chr(code)) else _DASHES.get(code, code)

    return rule


def _canon_rule(code: int) -> int | None:
    keep = code not in _INVISIBLE_LETTERS and chr(code).isalnum()
    return code if keep else None


# Invisible characters dropped (or read as a space), every dash read as `-` (see `fold_value`).
_DROP_FOLD = _FoldTable(_folded_as(None))
_SPACE_FOLD = _FoldTable(_folded_as(ord(" ")))
# Letters and digits only, Hangul fillers dropped (`canon`).
_CANON = _FoldTable(_canon_rule)


def _bounded(text: str, folded: str) -> str:
    if len(folded) > MAX_FOLD_GROWTH * len(text) + FOLD_GROWTH_SLACK:
        raise RecordError("record-normalisation-expansion")
    return folded


def decompose(text: str) -> str:
    """NFKC, case-folded, then NFKD (so marks stand apart from their letters). Raises RecordError
    if that grows the text past MAX_FOLD_GROWTH; checked after NFKC too, before more work."""
    composed = _bounded(text, unicodedata.normalize("NFKC", text))
    return _bounded(text, unicodedata.normalize("NFKD", composed.casefold()))


def _percent_dashes(folded: str) -> str:
    for encoded in _PERCENT_DASHES:
        folded = folded.replace(encoded, "-")
    return folded


def fold_value(text: str) -> str:
    """A string as label values are matched: NFKC, case-folded, invisible characters (controls,
    format characters, combining marks; see `invisible`) dropped, every dash and `_` (also
    percent-encoded) read as `-` (so `B02_Support_Escalation`, `b02\u2013support` and `SCN__...`
    match)."""
    return _percent_dashes(decompose(text).translate(_DROP_FOLD))


def folds(text: str) -> tuple[str, ...]:
    """The folded forms a key token is looked for in: invisible characters dropped (so
    `is_mal<NUL>icious` is one token) and, if `text` itself holds one, read as a space (so
    `ab<NUL>is_malicious` is two). Either form holding a label key is enough (fail closed). A mark
    that only appears when a letter is decomposed (`é`) is not one: it adds no second form."""
    decomposed = decompose(text)
    dropped = decomposed.translate(_DROP_FOLD)
    if len(dropped) == len(decomposed) or len(text.translate(_DROP_FOLD)) == len(text):
        return (_percent_dashes(dropped),)
    spaced = _percent_dashes(decomposed.translate(_SPACE_FOLD))
    dropped = _percent_dashes(dropped)
    return (dropped,) if spaced == dropped else (dropped, spaced)


def squash(folded: str) -> str:
    """Letters and digits only: `B02 Support Escalation` and `B02SupportEscalation` both match the
    catalogue name `b02-support-escalation` this way."""
    return NOT_ALNUM.sub("", folded)


def unescape_quotes(folded: str) -> str:
    """Free text with HTML entities decoded and escaped quotes (`\\"`, `\\u0022`) read as quotes,
    so a key written inside escaped JSON (a JSON string in a log line, HTML) is seen as a key."""
    if "&" in folded:
        folded = html.unescape(folded)
    if "\\" in folded:
        folded = ESCAPED_QUOTE.sub(lambda m: m[1] or ('"' if m[2] == "22" else "'"), folded)
    return folded


def word_start_stem(folded: str, squashed: str) -> bool:
    """Whether a WORD_START_STEMS stem occurs in `squashed` (= `squash(folded)`) starting at the
    start of a word of `folded` (`ex pected` counts: a stem may run across words, but must start
    one)."""
    hits = [match.start() for match in WORD_START_STEM.finditer(squashed)]
    if not hits:
        return False
    starts: set[int] = set()
    length = 0
    for word in NOT_ALNUM.split(folded):
        if word:
            starts.add(length)
            length += len(word)
    return any(at in starts for at in hits)


class Redactor:
    def __init__(
        self,
        names: tuple[str, ...],
        telemetry: Mapping[str, Telemetry] | None = None,
        known: frozenset[str] = frozenset(),
    ) -> None:
        folded = sorted({fold_value(name) for name in names})
        self._names = re.compile("|".join(map(re.escape, folded))) if folded else None
        squashed = sorted({squash(name) for name in folded} - {""})
        self._squashed = re.compile("|".join(map(re.escape, squashed))) if squashed else None
        self._telemetry = dict(telemetry or {})  # by source type (weak words)
        self.paths = Paths(known, self.value)

    def value(self, text: str) -> bool:
        """Whether a string holds a scenario ID or a catalogue scenario name."""
        return self._folded_value(fold_value(text))

    def _folded_value(self, folded: str) -> bool:
        if SCENARIO_ID.search(folded) or (self._names and self._names.search(folded)):
            return True
        squashed = squash(folded)
        if SCENARIO_ID_SQUASHED.search(squashed):
            return True
        return bool(self._squashed and self._squashed.search(squashed))

    def is_label_key(
        self, name: str, path: list[str | int], telemetry: Telemetry | None = None
    ) -> bool:
        """Whether a key at `path` is a label. `telemetry` is the record's source contract
        inside source content, else None: a weak word is exempt only where it declares it."""
        if self.value(name):  # a key that is a scenario ID or name is itself a label
            return True
        rule = label_key(name)
        if rule == "weak" and telemetry is not None:
            return (*relative_parts(path), *canon_parts(name)) not in telemetry.paths
        return rule is not None

    @staticmethod
    def _token_rule(token: str, telemetry: Telemetry | None) -> bool:
        """A key token in free text: a weak word is exempt if the source declares it anywhere."""
        rule = label_key(token)
        if rule == "weak" and telemetry is not None:
            parts = canon_parts(token)
            return not parts or parts[-1] not in telemetry.names
        return rule is not None

    def walk(
        self,
        node: Json,
        path: list[str | int],
        hits: list[tuple[str, str]],
        *,
        telemetry: Telemetry | None = None,
        where: str | None = None,
    ) -> Json:
        """Redact `node` at `path`. `where` is `path` already rendered (`Paths.prefix`); each
        level is rendered once, from its parent's. `path` is extended and restored in place, never
        copied per key: a wide object deep in a record stays linear (L4)."""
        if where is None:
            where = self.paths.prefix(path)
        if isinstance(node, dict):
            kept: dict[str, Any] = {}
            for name, child in node.items():
                here = self.paths.child(where, name)
                if self.is_label_key(name, path, telemetry):
                    hits.append(("label-key", self.paths.show(here)))
                    continue
                value = child
                if isinstance(child, list) and is_metadata_labels(path, name):
                    value = self._entries(child, here, hits)
                path.append(name)
                try:
                    kept[name] = self.walk(value, path, hits, telemetry=telemetry, where=here)
                finally:
                    path.pop()
            return kept
        if isinstance(node, list):
            items: list[Any] = []
            here = self.paths.child(where, 0)
            for i, child in enumerate(node):
                path.append(i)
                try:
                    items.append(self.walk(child, path, hits, telemetry=telemetry, where=here))
                finally:
                    path.pop()
            return items
        if isinstance(node, str):
            return self._string(node, path, hits, telemetry=telemetry, where=where)
        return node

    def _string(
        self,
        text: str,
        path: list[str | int],
        hits: list[tuple[str, str]],
        *,
        telemetry: Telemetry | None,
        where: str | None = None,
    ) -> Json:
        """A string. An embedded JSON object/array (after any BOM or whitespace) is parsed,
        redacted and re-serialised, only if something was removed, so clean `raw_data` stays byte
        for byte; one that starts like JSON (JSON_LIKE) but does not parse is replaced whole. Any
        other string is redacted whole if it holds a label value, a label key token (`key=value`,
        `"key":`, `<key>`) or a strong label stem in any syntax (free text such as a syslog line
        with JSON after its prefix, a Python repr or XML)."""
        if where is None:
            where = self.paths.prefix(path)
        document = text.lstrip(JSON_LEAD)
        if document[:1] in {"{", "["}:
            embedded = self._embedded(text, document, path, hits, telemetry=telemetry, where=where)
            if embedded is not None:
                return embedded
        forms = folds(text)
        if self._folded_value(forms[0]):
            hits.append(("label-value", self.paths.show(where)))
            return REDACTED
        if any(self._key_in_text(form, telemetry) for form in forms):
            hits.append(("label-key-in-text", self.paths.show(where)))
            return REDACTED
        return text

    def _embedded(
        self,
        text: str,
        document: str,
        path: list[str | int],
        hits: list[tuple[str, str]],
        *,
        telemetry: Telemetry | None,
        where: str,
    ) -> Json | None:
        """`text` as an embedded JSON document (`document` is it without its lead), or None if
        it is not one and is to be checked as free text."""
        try:
            embedded = parse_json(document)
        except DuplicateKeyError:
            # Only the last value of a repeated key would be checked (N1): fail closed.
            hits.append(("duplicate-key-json", self.paths.show(where)))
            return REDACTED
        except ValueError:
            if JSON_LIKE.match(document):
                # Starts like JSON but does not parse (trailing text, a Python repr, an integer
                # over 4300 digits): its keys cannot be checked, so fail closed.
                hits.append(("unparsed-json", self.paths.show(where)))
                return REDACTED
            return None
        if not isinstance(embedded, dict | list):
            return None
        scan(embedded, len(path))  # depth counts from here: nesting stays bounded
        inner: list[tuple[str, str]] = []
        redacted = self.walk(embedded, path, inner, telemetry=telemetry, where=where)
        if inner:
            hits.extend(inner)
            return dump_line(redacted)
        return text  # keys were checked one by one, values by the walk

    def _key_in_text(self, folded: str, telemetry: Telemetry | None) -> bool:
        folded = unescape_quotes(folded)
        tokens = (*KEY_IN_TEXT.findall(folded), *TAG_IN_TEXT.findall(folded))
        if any(self._token_rule(token, telemetry) for token in tokens):
            return True
        squashed = squash(folded)
        if STEMS_ANYWHERE.search(squashed):
            return True
        declared = telemetry is not None and "verdict" in telemetry.names
        if "verdict" in squashed and not declared:
            return True
        return word_start_stem(folded, squashed)

    def _base64(
        self, text: Json, path: list[str | int], hits: list[tuple[str, str]], telemetry: Telemetry
    ) -> Json:
        """CloudEvents `data_base64`: decoded and checked like `data`, or the record is refused."""
        if not isinstance(text, str):
            return text  # the schema check reports the type
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except binascii.Error:
            raise RecordError("envelope-data-base64-undecodable") from None
        except UnicodeDecodeError:
            # Binary content cannot be checked for labels: refuse it rather than pass it along.
            raise RecordError("envelope-data-base64-uncheckable") from None
        if "\x00" in decoded:
            # Valid UTF-8 with NULs is UTF-16 (or other binary) text: it cannot be checked either.
            raise RecordError("envelope-data-base64-uncheckable")
        inner: list[tuple[str, str]] = []
        redacted = self._string(decoded, path, inner, telemetry=telemetry)
        if not inner:
            return text
        hits.extend(inner)
        return base64.b64encode(str(redacted).encode("utf-8")).decode("ascii")

    def _entries(self, items: list[Any], here: str, hits: list[tuple[str, str]]) -> list[Any]:
        kept = [x for x in items if not label_entry(x)]
        shown = self.paths.show(here)
        hits.extend(("label-entry", shown) for _ in range(len(items) - len(kept)))
        return kept

    def record(
        self, record: dict[str, Any], kind: str, *, conforms: bool = False
    ) -> tuple[dict[str, Any], list[tuple[str, str]]]:
        """Redact one record. A source contract's weak words are telemetry in the source content
        only if `conforms`: the content matches the contract of the source the record names
        (`Checker.conforms`), so a record cannot borrow another source's exemptions (N5)."""
        hits: list[tuple[str, str]] = []
        top: dict[str, Any] = {}
        source_content = SOURCE_CONTENT.get(kind, frozenset())
        source = source_name(record, kind)
        telemetry = Telemetry()
        if conforms and source in self._telemetry:
            telemetry = self._telemetry[source]
        for name, child in record.items():
            key = canon(name)
            is_extension_label = key.startswith("sentinel") and key not in SENTINEL_EXTENSIONS
            if kind == "raw" and (is_extension_label or key in ENVELOPE_LABEL_KEYS):
                hits.append(("label-extension", self.paths([name])))
                continue
            if self.is_label_key(name, []):
                hits.append(("label-key", self.paths([name])))
                continue
            if kind == "raw" and key == "database64":
                top[name] = self._base64(child, [name], hits, telemetry)
                continue
            inside = telemetry if key in source_content else None
            top[name] = self.walk(child, [name], hits, telemetry=inside)
        return top, hits


def source_document(record: dict[str, Any], kind: str) -> Json:
    """The source's own record, as its input contract describes it: a raw record's `data` (or
    `data_base64` decoded), an event's `raw_data` parsed. None if there is none or it cannot be
    read; the redaction reports that separately."""
    if kind == "raw":
        if "data" in record or "data_base64" not in record:
            return record.get("data")
        text = record["data_base64"]
        try:
            text = base64.b64decode(str(text), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    elif kind == "event":
        text = record.get("raw_data")
    else:
        return None
    if not isinstance(text, str):
        return None
    try:
        document = parse_json(text.lstrip(JSON_LEAD))
        scan(document)
    except (ValueError, RecordError):
        return None
    return document


def source_name(record: dict[str, Any], kind: str) -> str | None:
    """The source type whose contract describes the record's source content: a raw record's
    `sentinelsourcetype` (or the one in its `type`), an event's `metadata.log_provider`."""
    if kind == "raw":
        name = source_type_of(record)[0]
    elif kind == "event":
        metadata = record.get("metadata")
        name = metadata.get("log_provider") if isinstance(metadata, dict) else None
    else:
        name = None
    return name if isinstance(name, str) else None


# --- checks ------------------------------------------------------------------------------------
class Checker:
    def __init__(
        self,
        canonical: dict[str, Any],
        source_dir: Path,
        paths: Paths,
        restricted: Restricted | None = None,
    ) -> None:
        defs = canonical["$defs"]
        self.paths = paths
        self._restricted = restricted

        def validator(ref: str) -> Draft202012Validator:
            schema = {"$schema": canonical["$schema"], "$ref": f"#/$defs/{ref}", "$defs": defs}
            return Draft202012Validator(schema, format_checker=FORMAT_CHECKER)

        self.raw = validator("RawRecord")
        self.event = validator("ocsf.Event")
        self.entity = validator("Entity")
        self.indicator = validator("stix.Indicator")
        self.classes = canonical_classes(canonical)
        self._source_dir = source_dir
        self._sources: dict[str, Draft202012Validator | None] = {}

    def source(self, name: str) -> Draft202012Validator | None:
        """The input contract for a source type, or None (also for a name that is not one).

        Raises RecordError if the contract cannot be read: one record fails, not the run.
        """
        if len(name) > SOURCE_TYPE_MAX_LEN or not SOURCE_TYPE.match(name):
            return None  # checked before any path is built: no ENAMETOOLONG
        if name in self._sources:
            return self._sources[name]
        path = self._source_dir / f"{name}.schema.json"
        try:
            refuse_restricted(path, self._restricted)  # resolved, by name and by identity
        except UsageError:
            raise RecordError("record-source-contract-restricted") from None
        try:
            schema = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
        except OSError:
            raise RecordError("record-source-contract-unreadable") from None
        validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER) if schema else None
        # The name is input: cache contracts, but not an unbounded number of misses.
        if validator is not None or len(self._sources) < MAX_FINDINGS:
            self._sources[name] = validator
        return validator

    def conforms(self, name: str, document: Json) -> bool:
        """Whether `document` (a record's source content) matches the input contract of the
        source type `name`: only then may that contract's weak words be telemetry in it (N5).
        False if there is no contract, or it cannot be read (fail closed)."""
        if not isinstance(document, dict):
            return False
        try:
            validator = self.source(name)
        except RecordError:
            return False
        return validator is not None and validator.is_valid(document)


def kind_of(record: dict[str, Any]) -> str:
    shaped = GROUND_TRUTH_SHAPE & {canon(key) for key in record}
    if shaped or fold_value(str(record.get("id", ""))).startswith("scn--"):
        return "ground-truth"
    if "specversion" in record:
        return "raw"
    if "class_uid" in record:
        return "event"
    if str(record.get("id", "")).startswith("ent--"):
        return "entity"
    if record.get("spec_version") == "2.1" and record.get("type") == "indicator":
        return "stix-indicator"
    return "unknown"


def check_other(
    record: dict[str, Any],
    validator: Draft202012Validator,
    *,
    kind: str,
    paths: Paths,
    report: Report,
    where: str,
) -> bool:
    """Sentinel entities and STIX 2.1 indicators: validate against the canonical schema."""
    keep = True
    for error in validator.iter_errors(record):
        path = paths(error.absolute_path)
        report.add(Finding(f"{kind}-{error.validator}", "error", kind, "-", path), where)
        keep = False
    return keep


def envelope_time_to_utc(record: dict[str, Json], note: Callable[[str, str, str], None]) -> bool:
    """Convert the CloudEvents `time` to UTC in place. False if it has no zone or is malformed."""
    time = record.get("time")
    if not isinstance(time, str):
        return True  # absent or wrong type: the schema check reports it
    converted, status = to_utc(time)
    if status == "offset" and converted:
        record["time"] = converted
        note("envelope-time-converted-to-utc", "fixed", "time")
    elif status in {"no-zone", "malformed"}:
        note(f"envelope-time-{status}", "error", "time")
        return False
    return True


def source_type_of(record: dict[str, Any]) -> tuple[object, str | None, str]:
    """The record's source type, the one in its `type`, and where one was too long ("" if not).

    A source type longer than SourceType allows is never returned: it would name a file.
    """
    event_type = str(record.get("type", ""))
    match = RAW_TYPE.match(event_type)
    in_type = match.group(1) if match else None
    name = record.get("sentinelsourcetype") or in_type
    if isinstance(name, str) and len(name.encode("utf-8")) > SOURCE_TYPE_MAX_LEN:
        return None, in_type, "sentinelsourcetype"
    if match is None and RAW_TYPE_ANY_LENGTH.match(event_type):
        return name, None, "type"
    return name, in_type, ""


def envelope_source_type(
    record: dict[str, Any],
    in_type: str | None,
    too_long: str,
    note: Callable[[str, str, str], None],
) -> bool:
    """Check `sentinelsourcetype` against its bound and the `type`. False = reject."""
    keep = True
    if too_long:
        note("envelope-sourcetype-too-long", "error", too_long)
        keep = False
    if in_type and record.get("sentinelsourcetype") is None:
        note("envelope-missing-sentinelsourcetype", "inconsistency", "sentinelsourcetype")
    elif in_type and record.get("sentinelsourcetype") != in_type:
        note("envelope-sourcetype-disagrees-with-type", "error", "sentinelsourcetype")
        keep = False
    return keep


def check_raw(
    record: dict[str, Any],
    checker: Checker,
    report: Report,
    where: str,
    *,
    strict: bool,
    known_valid: bool = False,
) -> bool:
    """Normalise `time` to UTC, then check the envelope and the source data. True = keep.
    `known_valid`: `data` already matched its contract (`Checker.conforms`), unchanged since."""
    name, in_type, too_long = source_type_of(record)
    validator = checker.source(name) if isinstance(name, str) else None
    # The source type is input: it is printed only if it names an input contract.
    source = name if validator is not None and isinstance(name, str) else "?"

    def note(code: str, severity: str, path: str) -> None:
        report.add(Finding(code, severity, "raw", source, path), where)

    keep = envelope_time_to_utc(record, note)
    keep = envelope_source_type(record, in_type, too_long, note) and keep
    for attribute in record:  # not `name`: that is the source type, used below
        if attribute not in CLOUDEVENTS_CONTEXT and attribute not in SENTINEL_EXTENSIONS:
            # RawRecord is closed (`unevaluatedProperties: false`): any other attribute, even a
            # well-formed CloudEvents extension name, breaks the base and the record is rejected.
            valid = EXTENSION_NAME.match(attribute)
            note(
                "envelope-unknown-extension" if valid else "envelope-invalid-attribute-name",
                "error",
                checker.paths([attribute]),
            )
            keep = False
    for error in checker.raw.iter_errors(record):
        # sentinelsourcetype is reported above with its own code.
        if error.validator == "required" and "sentinelsourcetype" in error.message:
            continue
        note(f"envelope-{error.validator}", "error", checker.paths(error.absolute_path))
        keep = False

    data = record.get("data")
    if isinstance(data, dict) and isinstance(name, str):
        if validator is None:
            report.missing_schema(name)
        elif not known_valid:
            for error in validator.iter_errors(data):
                where_in = checker.paths(["data", *error.absolute_path])
                note(f"data-{error.validator}", "error" if strict else "inconsistency", where_in)
                keep = keep and not strict
        for parts, value in walk_strings(data, ["data"]):
            code = classify_native_time(value) if DATETIME_LIKE.match(value) else None
            if code:
                note(code, "inconsistency", checker.paths(parts))
    return keep


def check_event(record: dict[str, Any], checker: Checker, report: Report, where: str) -> bool:
    """OCSF base_event: normalise `time_dt` to UTC, check the arithmetic, validate the class."""
    class_uid = record.get("class_uid")
    # The class is input: it is printed only if the canonical schema defines it (not a bool).
    known = type(class_uid) is int and class_uid in checker.classes
    source = f"class {class_uid}" if known else "?"

    def note(code: str, severity: str, path: str) -> None:
        report.add(Finding(code, severity, "event", source, path), where)

    keep = True
    time_dt = record.get("time_dt")
    if isinstance(time_dt, str):
        converted, status = to_utc(time_dt)
        if status == "offset" and converted:
            record["time_dt"] = converted
            note("event-time-dt-converted-to-utc", "fixed", "time_dt")
        elif status in {"no-zone", "malformed"}:
            note(f"event-time-dt-{status}", "error", "time_dt")
            keep = False
        if isinstance(record.get("time"), int) and status in {"utc", "offset"}:
            instant = datetime.fromisoformat(str(record["time_dt"]))  # to_utc parsed it
            if (instant - EPOCH) // timedelta(milliseconds=1) != record["time"]:
                note("event-time-disagrees-with-time-dt", "error", "time")
                keep = False
    activity = record.get("activity_id")
    if isinstance(class_uid, int) and isinstance(activity, int):
        if record.get("type_uid") != class_uid * 100 + activity:
            note("event-type-uid-arithmetic", "error", "type_uid")
            keep = False
        if record.get("category_uid") != (class_uid % 100_000) // 1000:
            note("event-category-uid-arithmetic", "error", "category_uid")
            keep = False
    for error in checker.event.iter_errors(record):
        note(f"event-{error.validator}", "error", checker.paths(error.absolute_path))
        keep = False
    return keep


def walk_strings(
    node: Json,
    path: list[str | int],
) -> Iterator[tuple[list[str | int], str]]:
    if isinstance(node, dict):
        for name, child in node.items():
            yield from walk_strings(child, [*path, name])
    elif isinstance(node, list):
        for i, child in enumerate(node):
            yield from walk_strings(child, [*path, i])
    elif isinstance(node, str):
        yield path, node


def scan(node: Json, depth: int = 0) -> None:
    """Refuse what cannot be handled safely: deep nesting and strings with lone surrogates."""
    if depth > MAX_DEPTH:
        raise RecordError("record-too-deep")
    if isinstance(node, dict):
        for name, child in node.items():
            unpaired(name)
            scan(child, depth + 1)
    elif isinstance(node, list):
        for child in node:
            scan(child, depth + 1)
    elif isinstance(node, str):
        unpaired(node)


def unpaired(text: str) -> None:
    """A lone surrogate cannot be written as UTF-8: the record is rejected, not the run."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise RecordError("record-lone-surrogate") from None


def dump_line(value: Json) -> str:
    """Compact JSON; `allow_nan=False` so a non-finite number can never be written."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def reject_constant(_: str) -> Json:
    """`NaN`/`Infinity` are not JSON; the writer would emit them and break every reader."""
    raise ValueError


def finite_float(text: str) -> float:
    """A JSON number that overflows (`1e400`) is infinity in Python and `Infinity` when written:
    not JSON. The record is refused rather than passed along."""
    value = float(text)
    if not math.isfinite(value):
        raise RecordError("record-non-finite-number")
    return value


def unique_keys(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    """An object, or DuplicateKeyError if a key appears twice (`\\u` escapes decoded first)."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise DuplicateKeyError
    return obj


def parse_json(text: str | bytes) -> Json:
    """json.loads that raises only ValueError or RecordError (`RecursionError` included, and
    DuplicateKeyError for a key named twice in one object)."""
    try:
        return json.loads(
            text,
            parse_constant=reject_constant,
            parse_float=finite_float,
            object_pairs_hook=unique_keys,
        )
    except RecursionError:
        raise RecordError("record-too-deep") from None


# --- input -------------------------------------------------------------------------------------
Identity = tuple[int, int]  # (st_dev, st_ino)


@dataclass(frozen=True, slots=True)
class Restricted:
    """The identities of everything under a restricted ground-truth directory (L1), so a hard
    link, a bind mount or a renamed copy of the same inode is refused like the path itself."""

    files: frozenset[Identity] = frozenset()
    dirs: frozenset[Identity] = frozenset()

    @classmethod
    def scan(cls, roots: Iterable[Path]) -> Restricted:
        files: set[Identity] = set()
        dirs: set[Identity] = set()
        for root in roots:
            if not root.is_dir():
                continue
            for top, subdirs, _ in os.walk(root):
                for name in subdirs:
                    if "groundtruth" in path_canon(name):
                        cls._collect(Path(top) / name, files, dirs)
        return cls(frozenset(files), frozenset(dirs))

    @staticmethod
    def _collect(directory: Path, files: set[Identity], dirs: set[Identity]) -> None:
        for top, _, names in os.walk(directory):
            dirs.add(identity(Path(top)))
            for name in names:
                with contextlib.suppress(OSError):
                    files.add(identity(Path(top) / name))

    def holds(self, path: Path) -> bool:
        """Whether `path` is, or lies inside, restricted ground truth (by identity)."""
        with contextlib.suppress(OSError):
            if path.is_file() and identity(path) in self.files:
                return True
        for candidate in (path, *path.resolve().parents):
            with contextlib.suppress(OSError):
                if candidate.is_dir() and identity(candidate) in self.dirs:
                    return True
        return False


def identity(path: Path) -> Identity:
    status = path.stat()
    return status.st_dev, status.st_ino


def refuse_restricted(path: Path, restricted: Restricted | None = None) -> None:
    """Refuse a path that names ground truth (any spelling, after resolving links) or that is
    the same file or directory as restricted ground truth."""
    named = any("groundtruth" in path_canon(part) for part in path.resolve().parts)
    if named or (restricted is not None and restricted.holds(path)):
        raise UsageError(f"{display(path)}: ground truth is restricted; this tool never reads it")


@dataclass(frozen=True, slots=True)
class Input:
    """One input file. `label` is its relative name; it is input too (M2), so the report and the
    output use it only if `safe`, and otherwise the index."""

    index: int
    path: Path
    label: str
    safe: bool

    @property
    def shown(self) -> str:
        return f"`{self.label}`" if self.safe else "(name withheld: unsafe)"

    def target(self, out: Path) -> Path:
        if self.safe:
            return out / Path(self.label).with_suffix(".ndjson")
        return out / f"input-{self.index}.ndjson"


def label_for(path: Path, root: Path | None, base: Path) -> str:
    """A stable relative name: relative to the cwd when inside it, else `<dir name>/<path under
    the directory argument>` (or the file name for a file argument)."""
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        pass
    if root is None:
        return path.name
    return f"{root.resolve().name or 'input'}/{path.relative_to(root).as_posix()}"


def safe_name(label: str, is_label_value: Callable[[str], bool]) -> bool:
    """A name safe to print and to copy into --out: plain ASCII parts, no control characters, no
    `|` or backticks (Markdown), no `..`, and no part that matches a label value."""
    parts = label.split("/")
    return all(SAFE_NAME.match(part) and part not in {".", ".."} for part in parts) and not any(
        is_label_value(part) for part in parts
    )


def expand(
    inputs: list[Path],
    *,
    base: Path,
    is_label_value: Callable[[str], bool],
    restricted: Restricted | None = None,
) -> tuple[list[Input], int]:
    """The input files, and how many files under a directory argument were skipped: a symlink,
    or a path that resolves outside that directory, could point anywhere (L2). Symlinked
    directories are not descended into. A file argument is read as given (after
    `refuse_restricted`)."""
    found: list[tuple[Path, Path | None]] = []
    skipped = 0
    for item in inputs:
        refuse_restricted(item, restricted)
        if item.is_dir():
            top = item.resolve()
            files: list[Path] = []
            for path in sorted(p for p in item.rglob("*") if p.suffix in DATA_SUFFIXES):
                if path.is_symlink() or not path.resolve().is_relative_to(top):
                    skipped += 1
                elif path.is_file():
                    refuse_restricted(path, restricted)
                    files.append(path)
            found.extend((path, item) for path in files)
        elif item.is_file():
            found.append((item, None))
        else:
            raise UsageError(f"{display(item)}: no such file or directory")
    result: list[Input] = []
    for index, (path, root) in enumerate(found, start=1):
        label = label_for(path, root, base)
        result.append(Input(index, path, label, safe_name(label, is_label_value)))
    return result, skipped


def plan_outputs(inputs: list[Input], dirs: list[Path], out: Path) -> dict[int, Path]:
    """Each input's output file. Refuses (M1) an --out that is or is inside an input directory,
    a target that is an input file, two inputs that would write the same file, and any target
    that already exists: the tool never replaces a file it did not write in this run (a sibling
    of an input, an earlier run's output, a symlink), so --out should be new or empty."""
    out_resolved = out.resolve()
    for directory in dirs:
        if out_resolved.is_relative_to(directory.resolve()):
            raise UsageError("--out must not be, or be inside, an input directory")
    sources = {item.path.resolve() for item in inputs}
    if any(out_resolved == source.parent for source in sources):
        raise UsageError("--out must not be an input directory")
    targets: dict[int, Path] = {}
    seen: dict[str, int] = {}
    for item in inputs:
        target = item.target(out)
        resolved = target.resolve()
        if resolved in sources:
            raise UsageError(f"input #{item.index}: its output would overwrite an input file")
        key = str(resolved).casefold()  # case-insensitive file systems collide too
        if key in seen:
            raise UsageError(f"inputs #{seen[key]} and #{item.index} would write the same file")
        seen[key] = item.index
        if target.is_symlink() or target.exists():
            raise UsageError(
                f"input #{item.index}: its output file already exists; this tool never replaces "
                "a file it did not write (use a new or empty --out)"
            )
        targets[item.index] = target
    return targets


class OutputError(Exception):
    """An output file could not be written; the input's records are not passed along."""


class OutputFile:
    """One input's clean lines, streamed as they are produced (never all held in memory) to a
    temp file beside the target. `commit` links it into place: no partial file, and a target that
    appeared since `plan_outputs` (or a symlink) is never replaced or written through. `close`
    removes the temp file whatever happened. With no target, nothing is written."""

    def __init__(self, target: Path | None) -> None:
        self._target = target
        self._stream: TextIO | None = None
        self._temp: Path | None = None

    def write(self, line: str) -> None:
        if self._target is None:
            return
        try:
            if self._stream is None:
                self._target.parent.mkdir(parents=True, exist_ok=True)
                handle, temp = tempfile.mkstemp(
                    dir=self._target.parent, prefix=".process-dataset-", suffix=".tmp"
                )
                self._temp = Path(temp)
                self._stream = os.fdopen(handle, "w", encoding="utf-8")
            self._stream.write(f"{line}\n")
        except OSError:
            raise OutputError from None

    def commit(self) -> None:
        if self._target is None or self._stream is None or self._temp is None:
            return  # nothing clean: no file, as before
        try:
            self._stream.close()
            self._target.hardlink_to(self._temp)
        except OSError:
            raise OutputError from None

    def close(self) -> None:
        if self._stream is not None:
            with contextlib.suppress(OSError):
                self._stream.close()
        if self._temp is not None:
            with contextlib.suppress(OSError):
                self._temp.unlink(missing_ok=True)


def display(path: Path) -> str:
    """A path for an error message: control characters escaped (it may be a hostile name)."""
    return str(path).encode("unicode_escape").decode("ascii")


def parse_line(data: bytes) -> Json:
    """The parsed value, or `Bad` with the finding code. Never raises for bad input."""
    try:
        return parse_json(data)
    except RecordError as problem:
        return Bad(problem.code)
    except ValueError:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        return Bad("record-not-a-json-object")


class InputError(Exception):
    """An input could not be read (opened, stat-ed or read part way); the message is not kept."""


def records(path: Path) -> Iterator[tuple[str, Json]]:
    """(location, parsed value or `Bad`). The location is the line number, or `[<index>]` for an
    item of a `.json` array (`1` for a `.json` object). Raises InputError if the file cannot be
    read."""
    try:
        yield from _records(path)
    except OSError:
        raise InputError from None  # the OS message can quote the (hostile) file name


def _records(path: Path) -> Iterator[tuple[str, Json]]:
    if path.suffix == ".json":
        # A whole-file document: refused by its size before it is read.
        if path.stat().st_size > MAX_JSON_BYTES:
            yield "1", Bad("record-oversized")
            return
        value = parse_line(path.read_bytes())
        if isinstance(value, list):
            for index, item in enumerate(value):
                yield f"[{index}]", item
        else:
            yield "1", value
        return
    with path.open("rb") as handle:
        number = 0
        while line := handle.readline(MAX_LINE_BYTES + 1):  # never more than one record's worth
            number += 1
            if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                while (rest := handle.readline(SKIP_CHUNK_BYTES)) and not rest.endswith(b"\n"):
                    pass  # skip the rest of the oversized line without holding it
                yield str(number), Bad("record-oversized")
                continue
            if line.strip():
                yield str(number), parse_line(line)


# --- run ---------------------------------------------------------------------------------------
def process(
    inputs: list[Input],
    *,
    targets: dict[int, Path] | None,
    checker: Checker,
    redactor: Redactor,
    strict: bool,
) -> Report:
    report = Report()
    for item in inputs:
        report.files.append(item.shown)
        output = OutputFile(None if targets is None else targets[item.index])
        written_before = report.written
        try:
            process_file(
                item, output, checker=checker, redactor=redactor, report=report, strict=strict
            )
            output.commit()
        except (InputError, OutputError) as error:
            # Visible, not fatal (fail open for visibility): this input's records are not passed
            # along, even those checked before the failure, and the run goes on.
            code = "input-unreadable" if isinstance(error, InputError) else "output-not-written"
            report.add(Finding(code, "error", "unknown", "?", "(root)"), f"#{item.index}")
            moved = report.written - written_before
            report.written -= moved
            report.rejected += moved + (
                1 if isinstance(error, InputError) else 0
            )  # the file itself
        finally:
            output.close()
    return report


def process_file(
    item: Input,
    output: OutputFile,
    *,
    checker: Checker,
    redactor: Redactor,
    report: Report,
    strict: bool,
) -> None:
    """Read, redact and check one input, streaming its clean lines to `output`."""
    for number, record in records(item.path):
        report.read += 1
        where = f"#{item.index}:{number}"
        if isinstance(record, Bad) or not isinstance(record, dict):
            code = record.code if isinstance(record, Bad) else "record-not-a-json-object"
            report.add(Finding(code, "error", "unknown", "?", "(root)"), where)
            report.rejected += 1
            continue
        line: str | None = None
        try:
            scan(record)
            kind = kind_of(record)
            report.by_kind[kind] += 1
            if kind == "ground-truth":
                report.dropped_ground_truth += 1
                report.add_redaction("ground-truth-document", "(root)")
                continue
            line = handle_record(
                record,
                kind,
                checker=checker,
                redactor=redactor,
                report=report,
                where=where,
                strict=strict,
            )
        except RecordError as problem:
            report.add(Finding(problem.code, "error", "unknown", "?", "(root)"), where)
        except INTERNAL_ERRORS:
            # Fail open for visibility: the record is reported and the run goes on. The
            # exception text is not reported; it may quote the input.
            report.add(Finding("record-internal-error", "error", "unknown", "?", "(root)"), where)
        if line is None:
            report.rejected += 1
        else:
            output.write(line)
            report.written += 1


def handle_record(
    record: dict[str, Json],
    kind: str,
    *,
    checker: Checker,
    redactor: Redactor,
    report: Report,
    where: str,
    strict: bool,
) -> str | None:
    """Redact and check one record. The line to write, or None if it is rejected."""
    source = source_name(record, kind)
    conforms = source is not None and checker.conforms(source, source_document(record, kind))
    redacted, hits = redactor.record(record, kind, conforms=conforms)
    if kind == "raw":
        # Nothing redacted: `data` is what was just validated, so it is not validated twice.
        known_valid = conforms and not hits
        keep = check_raw(redacted, checker, report, where, strict=strict, known_valid=known_valid)
    elif kind == "event":
        keep = check_event(redacted, checker, report, where)
    elif kind == "entity":
        keep = check_other(
            redacted, checker.entity, kind=kind, paths=checker.paths, report=report, where=where
        )
    elif kind == "stix-indicator":
        keep = check_other(
            redacted, checker.indicator, kind=kind, paths=checker.paths, report=report, where=where
        )
    else:
        report.add(Finding("record-unknown-kind", "error", "unknown", "?", "(root)"), where)
        keep = False
    for what, path in hits:
        report.add_redaction(what, path)
    return dump_line(redacted) if keep else None


def relative(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.name


def render(report: Report, *, now: datetime, out_dir: Path | None, strict: bool) -> str:
    stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# Schema inconsistency report, {stamp}",
        "",
        "Generated by `scripts/data/process_dataset.py`. It records codes, counts, field paths and",
        "line numbers only, never a field value: event content is hostile and may carry labels.",
        "",
        "## Base",
        "- Raw records: CloudEvents 1.0 `RawRecord` (`schemas/udm/v2`), `time` in RFC 3339 UTC,",
        "  and `data` against `data-model/v1/sources/<source>.schema.json`.",
        "- Normalised events: OCSF 1.10.0 `base_event`, Sentinel profile (`ocsf.Event`).",
        "- Entities and intel: Sentinel `Entity` and STIX 2.1 `indicator` (`schemas/udm/v2`).",
        "- Ground-truth documents (`Scenario`) are dropped whole; they never pass along.",
        "- Sentinel-owned timestamps are converted to UTC; a timestamp without a zone is rejected,",
        "  never guessed. Source-native timestamps in `data` are kept and reported below.",
        "",
        "## Summary",
        "| | |",
        "|---|---|",
        f"| Files | {len(report.files)} |",
        f"| Files skipped (symlinks, or outside their input directory) | {report.skipped} |",
        f"| Records read | {report.read} |",
        f"| Records written | {report.written if out_dir else 'none (check only)'} |",
        f"| Records rejected | {report.rejected} |",
        f"| Ground-truth documents dropped | {report.dropped_ground_truth} |",
        f"| Label redactions | {report.redaction_count - report.dropped_ground_truth} |",
        f"| Data checked strictly | {'yes' if strict else 'no'} |",
        "| Scenario names checked | "
        + (
            "no (catalogue not read) |"
            if report.catalogue_names is None
            else f"yes ({report.catalogue_names}) |"
        ),
        "",
        "Records by kind: "
        + (", ".join(f"{k} {n}" for k, n in sorted(report.by_kind.items())) or "none"),
        "",
        "## Inputs",
        "Locations below are `#<input>:<line>`, or `#<input>:[<item>]` for an item of a `.json`",
        "array (counted from 0). A name that is not plain ASCII, holds Markdown or",
        "control characters, or matches a label value is withheld (and not copied to --out).",
        "",
        "| # | File |",
        "|---|---|",
        *(f"| {index} | {shown} |" for index, shown in enumerate(report.files, start=1)),
        "",
    ]
    order = {"error": 0, "inconsistency": 1, "fixed": 2}
    findings = sorted(
        report.findings.items(),
        key=lambda item: (
            order[item[0].severity],
            item[0].kind,
            item[0].source,
            item[0].code,
            item[0].path,
        ),
    )
    lines += ["## Inconsistencies", ""]
    if findings:
        lines += [
            "| Severity | Kind | Source | Code | Field | Count | First locations |",
            "|---|---|---|---|---|---|---|",
        ]
        for finding, count in findings:
            where = ", ".join(report.locations[finding])
            lines.append(
                f"| {finding.severity} | {finding.kind} | {finding.source} | `{finding.code}` "
                f"| `{finding.path}` | {count} | {where} |"
            )
        if report.findings_overflow:
            lines.append(
                f"| - | - | - | `findings-overflow` | `-` | {report.findings_overflow} "
                f"| more than {MAX_FINDINGS} distinct rows |"
            )
    else:
        lines.append("None. Every record matches the base.")
    lines.append("")
    if report.schemas_missing:
        # The names are input (any string matching SourceType), so only counts are printed.
        lines += [
            "## Sources without an input contract",
            f"`data` was not checked for {len(report.schemas_missing)} source type(s) in "
            f"{sum(report.schemas_missing.values())} record(s): no "
            "`data-model/v1/sources/<source>.schema.json` matches their `sentinelsourcetype`.",
            "Their names are input and are not printed.",
            "",
        ]
    lines += ["## Redactions", ""]
    if report.redaction_count:
        lines += ["| What | Field | Count |", "|---|---|---|"]
        for (what, path), count in sorted(report.redactions.items()):
            lines.append(f"| {what} | `{path}` | {count} |")
        if report.redactions_overflow:
            lines.append(f"| redactions-overflow | `-` | {report.redactions_overflow} |")
    else:
        lines.append("None. No label material was found.")
    lines += [
        "",
        "## Codes",
        "- `error`: the record breaks the base and was not written.",
        "- `inconsistency`: the record was written; the difference needs a decision (fix the",
        "  source, or teach its normaliser the format).",
        "- `fixed`: the tool corrected it (a timestamp offset converted to UTC).",
        "- `data-time-*`: a source-native timestamp that is not RFC 3339 UTC. Its normaliser must",
        "  convert it to UTC (`no-zone`: the source's documented zone; `offset`/`nonstandard`:",
        "  parse and convert).",
        "",
    ]
    return "\n".join(lines)


def write_report(directory: Path, stem: str, text: str) -> Path:
    """Create `<stem>.md` in `directory`, or `<stem>-<n>.md` if that name is taken (a file, a
    symlink): never replaces a file and never writes through a link. Raises OSError."""
    for suffix in range(MAX_REPORT_SUFFIX):
        path = directory / (f"{stem}.md" if suffix == 0 else f"{stem}-{suffix}.md")
        try:
            handle = os.open(path, REPORT_FLAGS, 0o644)
        except FileExistsError:
            continue
        except OSError as error:
            if error.errno == errno.ELOOP:  # a symlink, on systems that report it this way
                continue
            raise
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        return path
    raise FileExistsError(errno.EEXIST, "every report name is taken")


def main(argv: list[str] | None = None, *, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("inputs", nargs="+", type=Path, help="data files or directories")
    parser.add_argument("--out", type=Path, help="write redacted, UTC-normalised records here")
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT_DIR)
    parser.add_argument("--source-schemas", type=Path, default=SOURCE_SCHEMAS)
    parser.add_argument(
        "--scenario-catalogue",
        type=Path,
        default=SCENARIO_CATALOGUE,
        help="public scenario catalogue whose names are label values",
    )
    parser.add_argument(
        "--allow-missing-catalogue",
        action="store_true",
        help="run without scenario names if the catalogue cannot be read (default: exit 2)",
    )
    parser.add_argument(
        "--strict", action="store_true", help="reject records whose data breaks the source contract"
    )
    args = parser.parse_args(argv)
    now = now or datetime.now(UTC)
    if REQUIRED_FORMATS - set(FORMAT_CHECKER.checkers):
        # Without rfc3339-validator jsonschema silently skips `date-time`: fail closed instead.
        sys.stderr.write(
            "error: a format checker (`date-time`, `uri`, `uri-reference`) is missing; "
            "`date-time` needs rfc3339-validator\n"
        )
        return 2
    try:
        # Every path the tool reads or writes is checked before anything is read (L1, L-C).
        restricted = Restricted.scan(RESTRICTED_ROOTS)
        for path in (args.report_dir, args.scenario_catalogue, args.source_schemas):
            refuse_restricted(path, restricted)
        contracts = load_contracts(args.source_schemas, restricted)
    except UsageError as error:
        sys.stderr.write(f"error: {error}\n")
        return 2
    try:
        names: tuple[str, ...] | None = catalogue_names(args.scenario_catalogue)
    except CatalogueError as error:
        if not args.allow_missing_catalogue:
            sys.stderr.write(
                f"error: the scenario catalogue {error}; scenario names could not be checked "
                "(pass --allow-missing-catalogue to run without them)\n"
            )
            return 2
        sys.stderr.write(f"warning: the scenario catalogue {error}; names are not checked\n")
        names = None
    canonical = json.loads(CANONICAL.read_text(encoding="utf-8"))
    redactor = Redactor(
        names or (),
        {source: Telemetry.of(contract) for source, contract in contracts.items()},
        known_keys(canonical, contracts.values()),
    )
    try:
        inputs, skipped = expand(
            args.inputs, base=Path.cwd(), is_label_value=redactor.value, restricted=restricted
        )
        targets = None
        if args.out is not None:
            refuse_restricted(args.out, restricted)
            dirs = [item for item in args.inputs if item.is_dir()]
            targets = plan_outputs(inputs, dirs, args.out)
    except UsageError as error:
        sys.stderr.write(f"error: {error}\n")
        return 2
    report = process(
        inputs,
        targets=targets,
        checker=Checker(canonical, args.source_schemas, redactor.paths, restricted),
        redactor=redactor,
        strict=args.strict,
    )
    report.catalogue_names = None if names is None else len(names)
    report.skipped = skipped
    try:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        report_path = write_report(
            args.report_dir,
            f"schema-inconsistency-{now.astimezone(UTC):%Y-%m-%dT%H%M%SZ}",
            render(report, now=now, out_dir=args.out, strict=args.strict),
        )
    except OSError:
        # The OS message can quote the (hostile) path; it is not echoed.
        sys.stderr.write("error: the report could not be written in --report-dir\n")
        return 2
    labels_left = args.out is None and bool(report.redaction_count)
    sys.stdout.write(
        f"{report.read} read, {report.written} clean, {report.rejected} rejected, "
        f"{report.skipped} skipped, {report.redaction_count} redactions; "
        f"report: {relative(report_path, Path.cwd())}\n"
    )
    # A skipped file is part of the dataset that was not checked, and a run that read nothing
    # checked nothing: neither passes (N6).
    unchecked = report.skipped > 0 or report.read == 0
    return 1 if report.rejected or labels_left or unchecked else 0


if __name__ == "__main__":
    sys.exit(main())
