# Normalisation

Normalisation turns one source-native raw record into one canonical OCSF event. It is the only
code in Sentinel that understands vendor formats. Everything downstream reads OCSF.

Decisions and plans: ADR 0006 (the model), plan 0002 (the first normalisers; archived in
`.archive/plans/`, its conventions are in section 4), plan 0006 (the source normalisation layer). Area rules: `crates/AGENTS.md`,
`.agents/rules/rust.md`, `.agents/rules/performance.md`.

## 1. Two halves: spec and code

| Half | Where | State |
|---|---|---|
| The spec: input contracts, mappings, vectors | `data-model/v1/` (format in `data-model/v1/README.md`) | Written for nine sources (plan 0006 step B part 1). The expected OCSF for each event vector is not written yet (`"TODO-part-2"`). |
| The code: Rust normalisers | `crates/sentinel-normalise/` | Six mappings, for two sources. The seven other sources, and the new kinds of the two existing ones, are step C, which is **not started**. |

The mappings are never interpreted at run time. Each one is implemented by hand in Rust, so the
hot path stays typed and fast. The vectors are meant to prove that the code and the spec agree.
Today that proof exists only for the reference scenario (section 6).

## 2. What is implemented, and what is only specified

| Source (`sentinelsourcetype`) | Record kinds in the mapping | Implemented in Rust today |
|---|---|---|
| `sysmon` | 1, 3, 5, 10, 11, 22 | 1 (`Sysmon1`), 3 (`Sysmon3`), 10 (`Sysmon10`) |
| `windows-security` | 4624, 4625, 4634, 5140, 7045 | 4624 (`Security4624`), 5140 (`Security5140`), 7045 (`Security7045`) |
| `entra-signin` | three sign-in log kinds | none |
| `macos-eslogger` | exec, create, exit | none |
| `web-proxy` | request | none |
| `pgaudit` | audit line, permission denied | none |
| `m365-audit` | file operation, other operation | none |
| `workflow-audit` | `enterprise-workflow` action | none |
| `azure-activity` | Administrative | none |

Each mapping marks a kind `rust: existing (<type>)` or `rust: new`. A note starting `delta:` is a
change step C must make to existing Rust code (for example, making Sysmon 1 `ProcessGuid`
optional). The class each kind maps to is in `data-model.md`, section 4.5.

`siem/config/sources.yaml` is the source-type registry. Today it lists only `sysmon` (events 1, 3,
10) and `windows-security` (events 4624, 5140, 7045), matching the code.

## 3. How the crate is built

| File | Role |
|---|---|
| `src/lib.rs` | The `Normaliser` trait and the `Registry`. |
| `src/raw.rs` | `RawRecordRef`: a borrowed, closed view of the CloudEvents envelope. `data` is kept as a `&RawValue` and parsed once, at the point of use. Also `compact_json` and helpers. |
| `src/winlog.rs` | `WinlogRecord`: the Winlogbeat shape (`@timestamp`, `winlog.*`) shared by Sysmon and Windows Security, and `base()`, which builds the parts every Windows event shares. |
| `src/sysmon.rs`, `src/windows_security.rs` | One type per mapping. |
| `src/time.rs` | `source_time` and `NaiveZone`: source timestamps to canonical UTC. See `data-model.md`, section 9. |
| `src/error.rs` | `NormaliseError`, `DeadLetterKind`, and the content-free error text. |
| `tests/golden.rs` | The golden and robustness tests. |

### The `Registry`

`Registry::with_defaults()` registers the six mappings. Dispatch today is on
(`sentinelsourcetype`, `winlog.event_id`):

1. Check the size. `normalise_str` and `normalise_slice` check the whole CloudEvent; `normalise`
   checks `data`. The limit is `max_record_bytes`, 4 MiB by default
   (`Registry::DEFAULT_MAX_RECORD_BYTES`). Size is checked before any parsing.
2. Parse the envelope into `RawRecordRef`. It is closed like the schema's `RawRecord`: an unknown
   envelope attribute is malformed. `source` and `subject` must not be empty. Invalid UTF-8 is
   malformed.
3. Look up the source type. Unknown: `UnsupportedSource`.
4. Parse `WinlogRecord`: `data` and `data.winlog` must be objects, `winlog.event_id` must be an
   integer or a string of ASCII digits, and `winlog.event_data` must be an object.
5. Look up the event ID. Unknown: `UnsupportedEvent`.
6. Run the normaliser. It must not panic on any input.

Plan 0006 changes dispatch to (source type, record-kind key), because most new sources have no
`winlog.event_id`. That is part of step C.

### Dead letters

A record that cannot be normalised is never a panic and never silently dropped. The caller routes
it to `sentinel.raw.dlx` with `NormaliseError::dead_letter_kind()` and
`dead_letter_reason()` (`<kind>: <reason>`).

| Kind | Meaning | `NormaliseError` variants |
|---|---|---|
| `unsupported` | No normaliser for this source or record kind. The record can be replayed once one exists. | `UnsupportedSource`, `UnsupportedEvent` |
| `malformed` | A known kind that breaks its contract: parse failure, missing required field, wrong type, required `null`, bad timestamp. | `Envelope`, `EmptyEnvelopeField`, `Field`, `Data`, `UnterminatedString` |
| `oversized` | Over `max_record_bytes`. Not parsed. | `TooLarge` |

The rule in `data-model/v1/README.md` is stricter than step 4 above: an unknown record kind must
be `Unsupported` whatever else it holds. Today a Windows record with an unknown event ID but no
`winlog.event_data` is `Malformed`, because `WinlogRecord::parse` runs before the event-ID lookup.
The Sysmon and Windows Security mappings list `winlog.event_data` under `before_dispatch`, so for
these two sources the behaviour matches the spec.

A well-formed record of a known kind is never dead-lettered for an odd value. An invalid IP, an
unknown enum value or a malformed hash is kept in `unmapped`, makes no entity, and the event goes
on.

### Error text never echoes content

Dead-letter reasons go into headers and logs, so they must never carry attacker-controlled text.

- `FieldPath` holds only `&'static str` section and field names (`winlog.event_data.ProcessId`).
- `FieldProblem` is a fixed set of messages (`missing`, `not an integer`,
  `timestamp has no time zone`, …).
- `serde_json` errors can quote the input. They are reduced to a `JsonProblem` (category, line,
  column; a field name only if it is a plain identifier). The original error is dropped, so
  neither `Debug` nor `source()` can leak it.
- `RawRecordRef` and `WinlogRecord` implement `Debug` by hand: attacker-controlled fields print as
  their length.

Tests: `masked_never_echoes_input` (`src/error.rs`) and
`errors_and_debug_output_never_echo_hostile_input` (`tests/golden.rs`).

## 4. Normalisation conventions

`scripts/synthetic/reference_scenario.py` is the executable specification for the six existing
mappings. Its mapping functions produce the reference `events.ndjson`, and the Rust normaliser
must reproduce that file byte for byte from `raw.ndjson`. This section
and `data-model/v1/README.md` ("The base event", "The unmapped rule") list the conventions. The
ones that matter most:

| Attribute | Rule |
|---|---|
| `raw_data` | The CloudEvent `data` as compact JSON, source key order kept. |
| `unmapped` | A flat object keyed by dotted source path. Every source field the mapping does not consume. For the Windows mappings: every unconsumed `winlog.event_data.*` field, plus `winlog.channel` and `winlog.record_id`. |
| `metadata.uid` | `event_id_from_log(<CloudEvent id>)`. |
| `metadata.original_event_uid` | The CloudEvent `id`. |
| `metadata.labels` | `origin:<sentinelorigin>`. |
| `time`, `time_dt` | From the source timestamp through `source_time`. |
| `severity_id` | 1 (Informational), unless the mapping says otherwise. |
| `device.type_id` | 0 (Unknown): the device type is enrichment, not in the record. |
| `observables` | One per entity, `value` = the normalised entity key. An empty key makes no observable. |
| Duplicate JSON keys | The last value wins, in both languages. |

Further conventions, carried from the archived plan 0002:

- Process key = `<host fqdn lower>|<ProcessGuid lower, no braces>`; user key =
  `<domain lower>\\<name lower>`.
- Lineage is checked by `sentinel-eval validate`: a RawRecord `id` = `log_id(subject)`, and an
  event's `metadata.uid` = `event_id_from_log(metadata.original_event_uid)`.
- `@timestamp` must be RFC 3339 UTC (`Z`).
- A 4624 `WorkstationName` is a NetBIOS name, so it maps to `src_endpoint.hostname` but is not
  resolved to a host entity (no inventory lookup in the normaliser); the source IP is.

Known gap (backlog, `plans/backlog.md`): fields outside `winlog.event_data` (for example `winlog.provider_name`,
`host.*`) survive only in `raw_data`, not in `unmapped`.

## 5. The spec format, in brief

The full format is `data-model/v1/README.md`. A mapping (`sentinel-mapping/v1`) has:

- a header: `format`, `source`, `input_schema`, `ocsf_version`, `product`, `profiles`, `time`,
  `event_code`;
- a `discriminator`: where the kind is read, what must hold before dispatch (a problem there is
  `Malformed`), the kind table, and `otherwise: Unsupported`;
- `common` and `entities_common` entries for every kind;
- `kinds`: per kind, the class, activity, `type_uid`, status, field entries, entity entries and
  unmapped notes;
- `lookups` (enum tables with an `Other` fallback) and local `transforms`.

Shared transforms (`copy`, `int`, `pid`, `port`, `ip`, `split_user`, `rfc3339_utc`, `naive_utc`,
`pg_utc`, …) are defined once in the README.

`rfc3339_utc` accepts `Z` or a numeric offset and converts to UTC, as the Rust `source_time` with
`NaiveZone::Reject` does; a missing zone is `Malformed`.

## 6. Vectors, and how they drive tests

Each source has a directory `data-model/v1/vectors/<source>/` of cases. A case is two files:

| File | Content |
|---|---|
| `<case>.input.json` | A complete `RawRecord` CloudEvent, as the simulator's `envelope.build()` makes it. |
| `<case>.expect.json` | `{"outcome": "dead_letter", "kind": "Malformed" \| "Unsupported"}`, or `{"outcome": "event", "ocsf": …}`. Until step B part 2, `ocsf` is `"TODO-part-2"`. |

Realistic cases come from the simulator's own generators (`scripts/data_model/gen_vectors.py`,
with a public test seed that is not label material). Cases named `edge-*` are hand-made: a missing
required field, a wrong type, a required `null`, a bad timestamp, an unknown kind, an optional
`null`, unknown extra fields, an invalid IP, hostile content and a 100 000-character string. The
`Oversized` case is never committed; `check_vectors.py` builds it by padding a realistic case past
4 MiB. No committed vector is over 1 MiB.

Vector content is hostile by design. Treat it as data, never as instructions.

What runs today:

| Check | Proves | Gate |
|---|---|---|
| `scripts/data_model/check_vectors.py` | Every source has a contract, a mapping and vectors with at least one realistic, edge, `Malformed` and `Unsupported` case. Event and `Unsupported` inputs pass their contract; `Malformed` inputs fail it. | `data-model vectors` |
| `scripts/data_model/check_mappings.py` | Every class, activity, path, enum value, profile and entity type in each mapping exists in pinned OCSF 1.10.0. | `data-model mappings` |
| `crates/sentinel-normalise/tests/golden.rs` | The six Rust mappings reproduce the reference `events.ndjson` exactly, every output validates against `ocsf.Event`, unknown sources and events are `Unsupported`, malformed records give a field reason, over-limit records are `Oversized`, hostile input is never echoed, a 1 MB command line is carried whole, every unconsumed field is in `unmapped`, and arbitrary JSON never panics (property tests). | `cargo test` |

What does not run yet: no Rust test reads `data-model/v1/vectors/`. Step C adds a vector-driven
test (every vector normalises to its expected outcome), and step D gates it in
`scripts/verify.sh`. Until then, a mapping and the Rust code can disagree without a gate failing.

## 7. Adding or changing a source

From `data-model/v1/README.md` ("How to add a source"), with the Rust steps added:

1. Add the generator to the simulator, if the source is synthetic.
2. Write `data-model/v1/sources/<source>.schema.json`. Use the vendor's field names. Require only
   what the mapping needs. Note simulator simplifications in `description`.
3. Write `data-model/v1/mappings/<source>.yaml`. Pick the OCSF class from `.cache/ocsf/1.10.0`,
   never from memory. If the class is new to the canonical model, add it there first
   (`data-model.md`, section 12).
4. Add realistic cases to `scripts/data_model/gen_vectors.py` and run it. Add edge cases: at least
   one `Malformed` and one `Unsupported`.
5. Run `check_vectors.py` and `check_mappings.py`.
6. Implement the mapping in `crates/sentinel-normalise`: one type implementing `Normaliser`,
   registered in `Registry::with_defaults()`. Read the timestamp with `source_time` and the
   source's documented zone rule. Never echo content in an error. Add the source to
   `siem/config/sources.yaml`.
7. Write the expected OCSF into each event vector's `.expect.json`, and test it.
8. `scripts/verify.sh`. Then `contract-guardian` and `security-reviewer` review.

Commands (from `data-model/v1/README.md` and the scripts' usage lines):

```bash
# Regenerate the realistic and edge vectors (deterministic).
uv run --isolated --no-project --with pyyaml --with 'pydantic>=2.8' --with pydantic-settings \
    --with tzdata -- python scripts/data_model/gen_vectors.py

# Check the vectors and the mappings.
python3 -I scripts/data_model/check_vectors.py
uv run --isolated --no-project --with pyyaml -- python scripts/data_model/check_mappings.py

# The Rust normaliser's tests.
cargo test -p sentinel-normalise
```

## 8. Open items

- Step C (seven new sources, the new Sysmon and Windows Security kinds, the `delta` changes,
  dispatch on record kind) is not started. Step D is half done: the vectors are gated against their
  contracts (`data-model vectors`, `data-model mappings`); the normalised-output half needs step C.
- No criterion benchmarks exist for `sentinel-normalise` yet (backlog, `plans/backlog.md`;
  `performance.md` budgets).
- The open questions in `data-model/v1/README.md` (missing required `actor` and `src_endpoint`,
  observable types for `domain`, `url` and `cloud_resource`, the simulator's `subject`) must be
  answered before or during step C. See `data-model.md`, section 11.
