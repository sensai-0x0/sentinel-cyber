# Plan 0006: source normalisation layer (`data-model/v1/`)

## Goal
Normalise every source the simulator emits into the canonical model, with each mapping written
down as data before it is written as code. `data-model/v1/` is the **normalisation layer**: one
input contract per source, one mapping from that source to OCSF, and test vectors. It is not a
second canonical model. Output stays `schemas/udm/v2` (OCSF 1.10.0; AGENTS.md invariant 8).

## Why this shape
The approach is the one most widely used in practice: per-source parsers that emit a single
open schema.
- **OCSF** is the target. It is used by Amazon Security Lake, Splunk, IBM, Cisco and the
  OCSF project's own mapping work.
- **Elastic ECS / Sigma field mappings** use the same idea: one mapping per source.
- **Declarative mappings** (field to attribute, with an enum lookup) are reviewable without
  reading Rust, can be diffed when a vendor changes a format, and give the vectors something to
  test against.

## Scope: nine sources

| Source (`sentinelsourcetype`) | Native format | Records | OCSF class |
|---|---|---|---|
| `entra-signin` | Azure Monitor `SignInLogs` export | sign-in, success or failure | Authentication (3002) |
| `windows-security` | Winlogbeat `winlog.*` | 4624, 4625, 4634, 5140, 7045 | Authentication (3002), SMB Activity (4006), Windows Service Activity (201004) |
| `sysmon` | Winlogbeat `winlog.*` | 1, 3, 5, 10, 11, 22 | Process Activity (1007), Network Activity (4001), File System Activity (1001), DNS Activity (4003) |
| `macos-eslogger` | Endpoint Security `eslogger` JSON | exec, create, exit | Process Activity (1007), File System Activity (1001) |
| `web-proxy` | forward-proxy access log (JSON) | request | HTTP Activity (4002) |
| `pgaudit` | PostgreSQL `jsonlog` + pgaudit | read, permission denied | Datastore Activity (6005) |
| `m365-audit` | Unified Audit Log | SharePoint/OneDrive file operations; Exchange, Teams | File Hosting Activity (6006); API Activity (6003) |
| `workflow-audit` | application audit (JSON) | action on a business object | API Activity (6003) |
| `azure-activity` | Activity Log, Administrative | control-plane operation | API Activity (6003) |

New canonical classes: **4002, 4003, 6003, 6005, 6006**. Each is checked against the pinned
OCSF 1.10.0 (`scripts/check_ocsf_profile.py`). Adding them is additive: `udm_version` stays "2",
because nothing outside this repository consumes v2 yet. Step A also carried one tightening
(Authentication `status_id`); see the schema `$comment` changelog.

## Design summary
- `data-model/v1/sources/<source>.schema.json`: the input contract (JSON Schema 2020-12) for
  `data`. It lists the fields a mapping needs as required, and allows unknown fields: vendors add
  fields, and invariant 3 keeps them in `unmapped`.
- `data-model/v1/mappings/<source>.yaml`: the declarative mapping.
  - How records are told apart (discriminator).
  - Class and activity per record kind.
  - Field to OCSF attribute.
  - Enum lookups (with the `Other` fallback).
  - Entity extraction.
  - What goes to `unmapped`.
- `data-model/v1/vectors/<source>/`: raw inputs and the exact OCSF each must produce.
  - Edge cases are included: a missing required field, a wrong type, hostile content, an
    oversized record, and unknown extra fields.
- The Rust normaliser implements every mapping by hand. Mappings are not interpreted at run
  time: the hot path stays typed and fast. The vectors prove the code and the spec agree.
- The registry dispatches on (source type, record-kind key), not on `winlog.event_id` alone.
- **All time is UTC.** Every normaliser reads its source timestamp with
  `sentinel_normalise::source_time`, passing the source's documented rule for a missing zone
  (`NaiveZone::Utc` only where the vendor documents UTC, e.g. the M365 `CreationTime`;
  `NaiveZone::Reject` otherwise). An offset or a UTC zone name is converted; a missing zone is never
  guessed and dead-letters as `timestamp has no time zone`. Output `time` is epoch milliseconds and
  `time_dt` is RFC 3339 with `Z`.
- **Rollout order.** Consumers before producers: `sentinel_udm` (analysis, connector) and
  `sentinel-core` (correlate, eval) must carry the new classes before any normaliser emits 4002,
  4003, 6003, 6005, 6006 or the new Authentication attributes.
- **Before step C emits a new class** (contract review M1): the Rust mirror keeps some OCSF `*_id`
  attributes (`status_id`, `action_id`, `disposition_id`, `rcode_id`, `opcode_id`, `role_id`,
  `type_id`, `category_ids`) as plain integers where the schema and Python use the OCSF enum. A value
  outside the enum would pass Rust and be rejected downstream, dead-lettering a whole bundle. Either
  give them closed Rust types, or make step D's gate (every vector's output validates against
  `schemas/udm/v2` in `cargo test`) a precondition of step C. Step C does not merge without one.
- Invariants hold for every source:
  - `raw_data` is kept;
  - every unconsumed field goes to `unmapped`;
  - deterministic IDs;
  - no panic on any input;
  - error messages never echo content.

## Work breakdown

| Step | Owner | Proved by |
|---|---|---|
| A. Add classes 4002, 4003, 6003, 6005, 6006 to the schema, the Rust core mirror and examples; OCSF profile check | `rust-pipeline-engineer` | `udm validate`, `ocsf drift`, core tests |
| A2. Python mirror of the new classes | `opencti-integrator` | `pytest udm`, `mypy` |
| B. `data-model/v1/` source schemas, mappings and raw vectors (raw vectors from the simulator's own generators) | maker agent | vectors validate against source schemas |
| C. Normalisers for all nine sources; general registry dispatch; vector-driven tests | `rust-pipeline-engineer` | `cargo test` runs every vector |
| D0. Dataset check: `scripts/data/process_dataset.py` redacts labels, normalises Sentinel timestamps to UTC, checks the CloudEvents + OCSF base and source contracts, and writes `reports/data/schema-inconsistency-<UTC time>.md` | lead | `dataset tools` gate |
| D. `verify.sh` gate: vectors validate, normalised output validates against the canonical schema | maker agent | `data-model` gate |
| Review | `contract-guardian`, `security-reviewer` | verdicts in the merge commit |

## Gates
`scripts/verify.sh` passes, including the new `data-model` gate. Every vector normalises to
its expected OCSF exactly. Every normalised event validates against `schemas/udm/v2`.

## Amendment (2026-12-04): step C decisions
This settles the open design questions for step C and replaces rows C and D of the work breakdown
above with steps C1 to C19 (and C2b) below. Rows A, A2, B and D0 stand. Two decisions are ADRs:
[ADR 0011](../docs/adr/0011-normalising-what-the-source-does-not-say.md) and
[ADR 0012](../docs/adr/0012-observable-types-for-domain-url-and-cloud-resource.md), both Proposed.

**Revised after review (2026-12-04).** `contract-guardian` approved the amendment with fixes. It
found no problem with the OCSF facts or the version decisions. The fixes, by finding: H1 (decision
4, step C2b), M1 (decision 3, ADR 0011 §2 and §4, steps C3 and C4), M2 (decision 4, step C2), M3
(decision 9, steps C3 and C6), M4 ("Rollout"), and the low findings L1 to L6 where they apply.

**How the OCSF facts were checked.** Every OCSF fact below was read from the pinned definition
files in `.cache/ocsf/1.10.0`, the same files `scripts/check_ocsf_profile.py` loads, and each is
cited by file. The profile checker was run on the design: `python3 -I scripts/check_ocsf_profile.py`
reported `OK: 0 problem(s)`. `contract-guardian` reruns `scripts/verify.sh data` (the `ocsf drift`
gate) at steps C2 and C3.

**What exists today** (develop @ `8c603d4`):
- `Registry::with_defaults` registers Sysmon 1, 3, 10 and Windows Security 4624, 5140, 7045. Sysmon
  5, 11 and 22 are not implemented.
- `scripts/data_model/gen_vectors.py` called `envelope.build(..., subject=...)`, which develop's
  `simulator/emitter/envelope.py` `build()` does not accept. Step C1 fixed this (see Status).

### Decision 1: the M1 precondition. The step D gate lands first; closed Rust types are deferred
**Order.** Step C4, the vector gate in `cargo test`, merges before any normaliser emits 4002, 4003,
6003, 6005 or 6006. Closed Rust types for `status_id`, `action_id`, `disposition_id`, `rcode_id`,
`opcode_id`, `role_id`, `type_id` and `category_ids` are not a precondition. They are deferred, not
rejected (open question A6).

Why the gate, and why first:
- **It checks more than closed types would.** The gate validates every vector's whole output
  against `#/$defs/ocsf.Event`. That covers every enum the schema lists, including ones outside the
  M1 list (`logon_type_id`, `direction_id`, `user.type_id`, `file.type_id`, `share_type_id`, the
  `win_service` enums), and the patterns and ranges too (`Timestamp`, ports, `EpochMillis`). Closed
  types would cover eight attributes.
- **It is small and contract-free.** `crates/sentinel-normalise/tests/golden.rs` already builds the
  `ocsf.Event` validator. The gate is one test file in one crate. Closed types change public fields
  of `sentinel-core`. That is a `/contract-change` touching `sentinel-fingerprint` (`known.rs`
  compares `auth_protocol_id`) and `sentinel-eval`, and it would land while seven normalisers are
  being written.
- **It is needed anyway.** Plan 0006's gates already require "every normalised event validates".

**The gap closed types would close, and how it is closed instead.** A vector only checks the values
it exercises. Two rules cover the rest:
- **No `*_id` comes from the source.** Every `*_id` attribute a normaliser writes comes from a
  lookup constant in the normaliser, never from a source value. Today's code already follows this,
  and so does every mapping.
- **Lookup closure test.** Each source module has a unit test that walks every arm of every lookup
  table, plus its fallback. It validates each produced `*_id` against the schema enum of that
  attribute, read from `udm.schema.json`.

With both rules in place, a Rust normaliser cannot produce an out-of-enum value that the tests miss.
Closed types would add protection only for Rust *producers* other than the normaliser. None emits
activity events today.

### Decision 2: Windows 7045 has no actor. Omit it (ADR 0011)
OCSF 1.10.0 requires `actor` on Windows Service Activity: the class extends `system`
(`extensions/windows/events/windows_service_activity.json`), and `events/system/system.json` marks
`actor` and `device` `required`. 7045's `event_data` names no actor. The 7045 vector carries
nothing else that names one either: only `channel`, `computer_name`, `event_id`, `provider_name`
and `record_id`.

The normaliser emits **no `actor`**. Nothing is invented:
- not the provider (`Service Control Manager`), which logs the event and is not its actor;
- not `AccountName`, the run-as account, which is `win_service.service_start_name`.

The canonical schema already does not require `actor` on `ocsf.WindowsServiceActivity`, and
neither mirror does. Invariant 3 holds through the unmapped rule (decision 9): every `winlog.*`
field the mapping does not read, including any `winlog.user`, goes to `unmapped`. ADR 0011 records
this as a named place where the profile is looser than OCSF.

### Decision 3: required `src_endpoint` with no usable IP. Emit `{}`; it is still an event (ADR 0011)
This applies to 6003, 6005 and 6006 when the source address field is absent, `null`, empty or
invalid:
- `src_endpoint` is `{}`;
- an invalid value is kept in `unmapped` under its source path;
- no `ip` observable is emitted;
- the record stays an event of its class.

The schema requires `src_endpoint` on these classes, and `ocsf.NetworkEndpoint` has no required
property, so `{}` is valid in the schema and in both mirrors. It is not valid OCSF:
`objects/network_endpoint.json` has an `at_least_one` constraint. ADR 0011 names this looser spot.
It also rejects the alternatives: dead-lettering (invariant 1), a placeholder address (false
entity merges), and an optional `src_endpoint` (a type change, so a new `udm_version`).

The vectors this decides:
- the `edge-invalid-ip` cases of `workflow-audit`, `pgaudit`, `m365-audit` and `azure-activity`;
- any case where `ClientIP` or `callerIpAddress` is absent or `null`.

**Other endpoints** (ADR 0011 §2 and §4, revised after review):
- An endpoint carries only what the source vouches for, which may be only `port`, `os` or
  `location`. An endpoint with nothing in it is omitted unless the schema requires it. So `{}`
  appears only as `src_endpoint` on 6003, 6005 and 6006.
- **Sysmon 22 (4003)** sets `src_endpoint.hostname` from `winlog.computer_name` (the event's
  `Computer`), because the source vouches for the querying host. This meets OCSF `network`'s
  `at_least_one` of `src_endpoint` and `dst_endpoint`. No observable comes from it.
- **web-proxy (4002)**: an invalid `client_ip`, no `device`, and no valid `dest_ip`, no `host` and
  no `dest_port` leave both endpoints empty. Both are omitted; the record stays an event of 4002,
  with `client_ip` in `unmapped`. This is a named looser spot, with the new vector
  `web-proxy/edge-no-endpoint` (step C3).
- **Endpoints with only `port`** (Sysmon 3 and Windows 5140 today, with an invalid address), and
  Entra ID `src_endpoint` with only `os` or `location`, are named looser spots too.

### Decision 4: observable types for `domain`, `url`, `cloud_resource`. Needed now (ADR 0012)
They are needed for step C. ADR 0006 makes observables mandatory for every entity an event
involves, and the exact expected OCSF includes `observables`. Deciding later would mean rewriting
every expected file.

The types, from the pinned OCSF (`dictionary.json` `types`; `objects/dns_query.json`, `url.json`,
`file.json`, `_resource.json`):

| Entity | Observable type |
|---|---|
| `domain` | 1 Hostname |
| `url` | 6 URL String |
| `cloud_resource` | 10 Resource UID |

OCSF 1.10.0 has no domain-specific observable type. The step A examples already use these type
IDs, but not the mappings' observable names (below).

This is a contract change, made in one commit through `/contract-change` (step C2):
- a new `schemas/udm/v2/entity-observable-types.json`;
- Rust `EntityType::observable_type`;
- a `sentinel_udm` table;
- `scripts/data_model/check_mappings.py`, `scripts/synthetic/reference_scenario.py` and
  `scripts/synthetic/class_examples.py`, which read the file. `reference_scenario.py` `OBSERVABLE`
  (lines 95-102) is a fourth copy of the table today, and it goes.

Further rules from ADR 0012:
- **The value** of an observable is `normalise_key(type, key)`.
- **The name** is the mapping entity entry's `observable` field, verbatim. The mappings are
  authoritative. The grammar (ADR 0012 §3) is a dotted OCSF attribute path from the event root, with
  an array index only where the mapping fixes one element: `http_request.url.url_string`,
  `resources[0].uid`, `file.uri`, but `answers.rdata` and `process.file.hashes`. Three examples
  differ today, and step C2 changes them and their generator:
  - `event-http.json` names the URL observable `http_request.url`;
  - `event-api-activity.json` names the resource observable `resources.uid`;
  - `event-file-hosting.json` puts the URL in `file.path` and has no `url` observable. It changes
    to carry the URL in `file.uri` (through `extra`, decision 9), with no `file.path`, and a
    `file.uri` observable of type 6, as `m365-audit.yaml` says.
- **Resolution changes** (review finding H1). `type_id` is shared: host and domain use 1; service
  and cloud resource use 10. With resolution on (`type_id`, `value`), a DNS event whose
  `query.hostname` observable has only the host entity passes, though the domain entity was dropped.
  So the entity type is derived from (observable `name`, `type_id`) through the table, and an
  observable resolves to an entity with that type, the same `observable_type_id`, and `key` =
  `value`. The code stays `event_entity_unresolved`, narrowed: same rule, same object, same
  fail-open handling (ADR 0012 §4). It is a tightening under the wire-contract rule, so
  `udm_version` stays "2". Step C2b makes it.
- **The table is descriptive** for `Entity.observable_type_id`: nothing checks an entity's
  `observable_type_id` against its row on its own. Enforcing that, or changing a row, falls under
  the tightening rule.

### Decision 5: `metadata.log_name` and `subject`. Regenerate the vectors first
The simulator's `subject` is now `<index>/<document id>` (`simulator/emitter/envelope.py` `build`).
The index is `logs-<source type>-YYYY.MM.DD`. For every event:
- `metadata.log_name` is the index, by the README rule ("the subject before its first `/`"), which
  `RawRecordRef::index` already implements;
- `metadata.uid` and `metadata.original_event_uid` derive from `id`, which is `log_id(index,
  document id)`.

The inputs on develop carry the old subjects (a host name, a UPN or a database host) until step C1
merges, so the vectors **must be regenerated before any expected OCSF is written** (step C1, done):
- `gen_vectors.py` drops its `subject=` argument;
- `check_vectors.py` gains a lineage check: the subject splits into index and document id, and `id
  == log_id(index, document id)`.

This closes both README open questions, "Simulator `subject`" and "Lineage check on vectors". The
README text changes in step C3.

### Decision 6: `ProcessGuid` and `IpPort`. The contract is right; the code changes
The input contract requires what the mapping needs, and no more. The mappings already say so
(`sysmon.yaml`: `ProcessGuid`, `ParentProcessId`, `ParentProcessGuid` optional, "delta";
`windows-security.yaml`: `IpPort` `port_or_dash`, optional).

A Sysmon 1 without `ProcessGuid` still says what ran, with which command line, by whom. A 4624
without `IpPort` still says who logged on, from where. Requiring either field dead-letters the
whole record over a field whose absence loses nothing else. That is the fail-open breach invariant
1 forbids: a Critical command line would be lost because a collector dropped a GUID.

What the code does instead:
- `process.uid` and `src_endpoint.port` are not set;
- no `process` observable is emitted (its key needs the GUID);
- a present but malformed value is still Malformed, as the golden tests pin today (`IpPort: "x"`).

The reference scenario carries both fields, so its golden output does not change.

This covers 4624 and 4625 only. On 5140, `IpPort` stays required, as `windows-security.yaml` says
(`transform: port, required: true`) and the code does today.

Follow-up, not blocking: the simulator should emit `ProcessGuid` and `IpPort`. The contract notes
that Windows always writes both. Without them, simulated incidents have no process entities.

### Decision 7: `AuthenticationPackageName`. ASCII case-insensitive (a mapping change)
`auth_protocol` becomes ASCII case-insensitive:
- `windows-security.yaml` changes to `transform: [lower, lookup:auth_protocol]`, with keys `ntlm`
  and `kerberos`;
- the captions stay `NTLM` and `Kerberos`;
- no Unicode case folding: a look-alike such as `Kerberos` (its first letter is U+212A KELVIN SIGN) stays Other;
- no trimming: surrounding whitespace stays Other, with the value kept in `unmapped`;
- when the source text differs from the caption (`ntlm`), the text is also kept in `unmapped`
  under `winlog.event_data.AuthenticationPackageName`, so nothing the source said is lost;
- step C3 adds two vectors: `ntlm` gives 1, and the U+212A look-alike gives 99;
- the Python reference lower-cases with an ASCII-only fold, as the README's `lower` transform says
  (line 168, "Case-folded copy (ASCII)"). It never uses `str.lower()`, which maps U+212A to `k`:
  the look-alike would become `kerberos` and map to 2.

Why:
- No two authentication packages differ only by case, so the change cannot map a value wrongly.
- A collector or pipeline that changes case today turns a real NTLM logon into Other (99). That
  silently blinds the pass-the-hash stub, which matches `auth_protocol_id == 1`
  (`sentinel-fingerprint` `known.rs`): a false negative on a High or Critical chain.

The reference scenario writes `NTLM`, so the golden output does not change. `contract-guardian`
reviews the mapping change at step C3. `detection-auditor` confirms at step C7 that the eval is
unchanged against the develop baseline.

### Decision 8: who writes the expected OCSF. An independent Python reference, plus a hand check
The Rust code must not grade itself. So the expected OCSF of every event vector is **derived a
second time, independently, by a Python reference**. Its author is not the Rust author.

**What the reference is:**
- `scripts/data_model/reference/<source>.py`, run by `scripts/data_model/derive_expected.py`;
- stdlib plus `pyyaml==6.0.3`, as `check_mappings.py` runs;
- IDs from `scripts/synthetic/udm_ids.py`.

**How it is written:**
- **Lookup tables are loaded from the mapping YAML**, not copied. A table edit therefore reaches
  the reference, and the Rust code must follow.
- **The observable types are read from `schemas/udm/v2/entity-observable-types.json`**, not copied
  (ADR 0012 §5).
- **`lower` is ASCII-only** everywhere the mappings use it (decision 7). Unmapped keys follow the
  escaping rule (decision 9).
- **Field wiring and prose transforms are written by hand** from the YAML and the README. The
  author does not read `crates/sentinel-normalise/src`.
- The Rust author does not read `scripts/data_model/reference/`.

**What it writes:**
- `derive_expected.py` replaces each `"TODO-part-2"` with the derived event.
- It never touches a `dead_letter` expectation.
- `--check` re-derives every expected event and diffs it with the committed files.

**Calibration.** The reference must reproduce the reference scenario's `events.ndjson` exactly from
its `raw.ndjson`, for Sysmon 1, 3, 10 and Windows Security 4624, 5140, 7045. This proves the second
derivation agrees with the existing executable specification (`scripts/synthetic/reference_scenario.py`)
before it is trusted for new kinds.

**Hand check.** `contract-guardian` reviews one realistic expected event per record kind (24 kinds)
against the mapping and the pinned OCSF, when that source's reference lands.

**When Rust and the expected file disagree:**
- Neither side is edited to match the other. The mapping and README text decides.
- The side that departs from the text is fixed.
- If the text is ambiguous, the lead fixes the text first (with `contract-guardian`), then both
  sides.
- Each disagreement is recorded in the commit message. That is the evidence the second derivation
  earns its cost.

**Rejected alternatives:**
- **Snapshot the Rust output into the expected files.** The code would grade itself.
- **Hand-write 88 expected events.** These are slow and error-prone to write by hand: UUIDv5 IDs,
  compact `raw_data`, observables. A reviewer cannot recheck that many independently either.
- **A generic YAML interpreter.** The mappings' `when` conditions and about twenty transforms are
  prose. Making them machine-readable is a format change larger than step C.

### Decision 9: rules step C needs that the questions did not ask
- **The unmapped rule applies to Windows too.** `winlog.rs` `base()` keeps only `winlog.channel`,
  `winlog.record_id` and unconsumed `event_data`. The README rule covers every unread field:
  - other `winlog.*` keys (`provider_name` for `windows-security`, `x_vendor`, `user`, …);
  - top-level `data` keys (`x_collector`, and Winlogbeat's `agent`, `host`, `event`, …).

  The `edge-extra-fields` vectors need it. The reference raw records have no such keys, so the
  golden output does not change.
- **Unmapped keys are injective** (review finding M3). Two distinct source paths never produce one
  unmapped key, so no value is dropped and the attacker cannot choose which value survives.
  - Each segment is escaped as in JSON Pointer (RFC 6901), with `.` in the place of `/`: first `~`
    becomes `~0`, then `.` becomes `~1`. The escaped segments are joined with `.`.
  - Example: a top-level key `winlog.event_data.X` becomes `winlog~1event_data~1X`. It no longer
    collides with the nested `winlog` → `event_data` → `X`, which stays `winlog.event_data.X`.
  - Decision 9's wider walker makes this matter: a top-level key is now walked too.
  - A key repeated inside one object is one source path, not two. It keeps today's rule: the last
    value wins in `unmapped`, as Python's `json` does (`golden.rs`
    `duplicate_keys_follow_python_last_value_wins`), and `raw_data` keeps both.
  - Committed data has no key that this changes. Checked with Grep for JSON keys that contain `.`
    or `~`: `siem/incoming/synthetic/` has none in `raw.ndjson` (the dotted keys in `events.ndjson`
    are unmapped keys the normaliser wrote, with no `.` inside a segment). `data-model/v1/vectors/`
    has no `~` key. Its only dotted keys are the two Azure claim names in `identity.claims`, in all
    13 `azure-activity` inputs, and the mapping reads both (`azure-activity.yaml` lines 53-54), so
    neither reaches `unmapped`. The golden output does not change.
  - One test changes: the proptest `extra_event_data_fields_land_in_unmapped` (`golden.rs`)
    generates keys that contain `.` and looks them up unescaped. Step C6 makes it look them up
    escaped.
- **`raw_data`** is the compact form of `data` as received:
  - insignificant whitespace is removed;
  - key order, duplicate keys and number text are kept;
  - strings are re-encoded as JSON with non-ASCII left unescaped (`compact_json`).

  For the vectors, which `json.dumps` wrote, this equals `json.dumps(data, separators=(",", ":"),
  ensure_ascii=False)`. The README's "verbatim" is reworded to say exactly this.
- **Dispatch on a word, never echoed.** A source whose record kind is a word (`category`, `Workload`,
  `event` key) dead-letters an unknown kind as Unsupported. The reason names the source type and
  never the kind value. The kind is attacker-controlled; Windows event IDs stay as today, because
  they are parsed `u32`.
- **Typed or `extra`.** Attributes that the schema and the Rust mirror do not model are emitted
  through the open `extra` maps. This avoids a contract change in step C. Examples:
  `process.terminated_time`, `launch_type_id`, `exit_code`, `file.uri`, `metadata.tenant_uid`,
  `cloud`, `actor.user.org`, `src_endpoint.os`. The OCSF drift check over the expected events
  (step C5) still checks their names and enum values. Typing them is a later additive contract
  change.

### Rollout (review finding M4)
Consumers first, then producers.
1. **The table** (C2): the schema artefact, both mirrors' tables, and the generators that read it.
   Additive.
2. **The consumers** (C2b), in one commit: the resolution change in all three checkers
   (`sentinel-core` integrity, `sentinel-eval` validate, `sentinel_udm` integrity), the harness's
   test helper that resolves entities (`sentinel-eval/tests/score.rs`), and every entity reader
   that derives the type from `type_id` (`reference_scenario.py` `OBS_KIND`).
3. **The producers.** No normaliser emits a type 1 `domain` or a type 10 `cloud_resource`
   observable before C2b has merged. In the table below, C8 (Sysmon 22, `domain`), C11 (Azure
   Activity, `cloud_resource`), C14 (Microsoft 365, `url`) and C15 (web-proxy, `domain` and `url`)
   need C2b.

The plan-level rollout (Design summary) still holds: the new classes are in both mirrors already
(steps A and A2).

### Step C work breakdown
Each step fits one agent session, follows `/ship` (tests first) and merges only on green
`scripts/verify.sh`. Steps C9, C13 and C16 (the Python reference) can run in parallel with the
Rust steps. A Rust source step starts only after its source's reference step has landed.

| Step | Owner | Files | Proving test | Gate | Needs |
|---|---|---|---|---|---|
| **C1** Regenerate vectors with the develop envelope; lineage check (decision 5). **Done** (branch `chore/plan-0006-C1`, commit `c078e6f`) | lead (no agent owns `scripts/data_model/` or `data-model/v1/`) | `scripts/data_model/gen_vectors.py`, `scripts/data_model/check_vectors.py`, `data-model/v1/vectors/*/*.input.json` | `check_vectors.py` passes with the new lineage check. A second `gen_vectors.py` run changes nothing. Every `dead_letter` expectation is unchanged. | `verify.sh data` | |
| **C2** Observable types contract change (decision 4, ADR 0012 §1, §3, §5). Additive | `rust-pipeline-engineer` (schema, Rust, generators, examples) and `opencti-integrator` (Python), one branch, one commit via `/contract-change` | `schemas/udm/v2/entity-observable-types.json` (new: per entity type its `type_id` and caption, and `names` where a `type_id` is shared), `schemas/udm/v2/udm.schema.json` (`Entity.observable_type_id` description), `crates/sentinel-core/src/udm/entity.rs` (table and derivation from (`name`, `type_id`)), `packages/sentinel-udm/src/sentinel_udm/` (the same), `scripts/data_model/check_mappings.py`, `scripts/synthetic/reference_scenario.py` (`OBSERVABLE`, lines 95-102, and `OBS_KIND`, line 1252, read the file), `scripts/synthetic/class_examples.py` (reads the file; the mapping names), `schemas/udm/v2/examples/event-http.json`, `event-api-activity.json`, `event-file-hosting.json` (decision 4) and `event-dns.json` (in full, per A8: `src_endpoint.hostname` (ADR 0011 §2), activity 6 Traffic, `rdata` as `sysmon_query_results` gives it, the `answers.rdata` observable, and `winlog.provider_name` consumed); the architect updates `docs/developer/data-model.md` §4.8 | Each mirror's test compares its table with the file. A test that edits one side fails. Derivation unit tests on both sides: `query.hostname` gives `domain`, `device.hostname` gives `host`, `resources[0].uid` gives `cloud_resource`, an unlisted name on type 1 gives none. `check_mappings.py` rejects `pending`, and an entity entry whose (`observable`, `type_id`) does not derive its `entity`. Regenerating changes only the four examples; the reference scenario is byte for byte the same. | `verify.sh all` | |
| **C2b** Resolution on the derived entity type (review finding H1; ADR 0012 §4). A tightening; `udm_version` stays "2". **Done** (branch `feat/plan-0006-C2b`) | `rust-pipeline-engineer` (`sentinel-core`, `sentinel-eval`) and `opencti-integrator` (`sentinel_udm`), one branch, one commit via `/contract-change`; the architect updates the docs in the same branch | `crates/sentinel-core/src/udm/integrity.rs` (`event_entities`), `crates/sentinel-eval/src/validate.rs` (`event_references`), `crates/sentinel-eval/tests/score.rs` (the helper that resolves entities), `packages/sentinel-udm/src/sentinel_udm/integrity.py` (`_event_entities`), the tests on both sides, `schemas/udm/v2/udm.schema.json` (`$comment` changelog, below); architect: the integrity table (then in plan 0002, now `docs/developer/data-model.md` §8; `event_entity_unresolved` row), `docs/developer/data-model.md` (§4.8 and §8 row 9) | A mutation test on each side: a bundle whose DNS event has a `query.hostname` observable and carries only the `host` entity with that key fails with `event_entity_unresolved`; adding the `domain` entity makes it pass. The same for `resources[0].uid` with only a `service` entity. An observable with an unlisted name on type 1 fails. `sentinel-eval validate` reports the same DNS case. `test_entity_must_match_observable_type` passes unchanged. Every committed bundle and scenario still passes. | `verify.sh all` | C2 |
| **C3** Mapping and README amendments (decisions 3, 5, 7, 8, 9; ADR 0011 §2, §4) | lead | `data-model/v1/mappings/windows-security.yaml` (`auth_protocol`, with the source text kept in `unmapped` when it differs from the caption; the 7045 note; the session fields, see "The session fields" below), `sysmon.yaml` (entity `type_id` 1; `src_endpoint.hostname` from `winlog.computer_name` on 22), `web-proxy.yaml` (entity `type_id` 1 and 6; an endpoint with nothing in it is omitted), `m365-audit.yaml` (`type_id` 6), `azure-activity.yaml` (`type_id` 10), `scripts/data_model/gen_vectors.py` and the new vectors `windows-security/edge-auth-ntlm-lowercase`, `windows-security/edge-auth-kelvin-lookalike` and `web-proxy/edge-no-endpoint`, `data-model/v1/README.md` (close the open questions; list the ADR 0011 looser spots; the `raw_data`, unmapped-key escaping, dispatch and expected-OCSF rules; the observable `name` grammar) | `check_mappings.py` passes on the new type IDs and the list transform. `check_vectors.py` passes on the three new vectors. | `verify.sh data` | C2 |
| **C4** Vector gate in `cargo test`: the M1 precondition (decision 1) | `rust-pipeline-engineer` | `crates/sentinel-normalise/tests/vectors.rs` (new) | See "The step D gate" below. A mutation test feeds one output with `rcode_id: 12` and one with an `EpochMillis` string to the validation helper, and both must fail. A mutation test feeds `actor: {}`, a 1001 event without `device`, and `dst_endpoint: {}` to the ADR 0011 assertion helper, and each must fail. | `verify.sh rust` | C1 |
| **C5** Python reference framework, `windows-security` and `sysmon`; expected OCSF for both sources | lead, delegated to a general-purpose agent that never reads the Rust branch (A1, decided) | `scripts/data_model/derive_expected.py`, `scripts/data_model/reference/{common,windows_security,sysmon}.py`, the two sources' `*.expect.json`, `scripts/verify.sh` (`data-model expected`) | The reference reproduces `ws-to-dc-credential-theft/events.ndjson` exactly, except for the session-field delta allowed until C7 (see "The session fields" below). `--check` is clean. Every expected event passes `check_ocsf_profile.check_event` and the `ocsf.Event` schema. The reference reads `entity-observable-types.json`, folds case ASCII-only, and escapes unmapped keys (decisions 7, 8, 9). | `verify.sh data` | C1, C3 |
| **C6** Shared normaliser core | `rust-pipeline-engineer` | `crates/sentinel-normalise/src/{lib,raw,error,winlog}.rs` and a new `src/json_source.rs`; `crates/sentinel-normalise/tests/golden.rs` (the proptest `extra_event_data_fields_land_in_unmapped` looks keys up escaped, and its key alphabet gains `~` so `~0` is exercised as well as `~1`); `crates/sentinel-fingerprint/tests/catalogue.rs` (new `supports` key); `crates/sentinel-pipeline` call sites if the API moves | Golden output unchanged, byte for byte. New unit tests cover: dispatch to (source, kind key) with `Unsupported` for an unknown kind; the unmapped walker (an object is entered only when read; arrays whole; each segment escaped, `~` → `~0` then `.` → `~1`; a top-level `winlog.event_data.X` and the nested one both kept); `observable()` using `normalise_key` and never type 0; `UnsupportedKind` reasons never contain the kind. A proptest covers deep nesting and hostile keys, and that no two distinct source paths give one unmapped key. | `verify.sh rust` | C4 |
| **C7** `windows-security`: 4625, 4634; deltas (`IpPort` optional, `auth_protocol` case, the unmapped rule) | `rust-pipeline-engineer` | `crates/sentinel-normalise/src/windows_security.rs`, `tests/vectors.rs` (`PENDING` loses the source); for the session fields: `scripts/synthetic/reference_scenario.py` and the regenerated reference scenario (`ws-to-dc-credential-theft`) and examples (`schemas/udm/v2/examples/event-authentication.json`, `event-smb.json`, and the bundle examples `incident-bundle.json` and `incident-message.json`) | Every `windows-security` vector matches its expected file. The lookup closure test passes. `ntlm` gives 1, with `ntlm` kept in `unmapped`; the U+212A look-alike gives 99. 5140 without `IpPort` is still Malformed. The golden test changes only by the session fields, which C7 regenerates (see "The session fields" below). | `verify.sh all` | C5, C6 |
| **C8** `sysmon`: 5, 11, 22; deltas (`ProcessGuid` and parent fields optional, `User` optional on 3, `provider_name` → OS, string ports, `null` `ParentCommandLine`) | `rust-pipeline-engineer` | `crates/sentinel-normalise/src/sysmon.rs`, `tests/vectors.rs` | Every `sysmon` vector matches. Every 22 event carries `src_endpoint.hostname`. `QueryResults` parsing is unit-tested on hostile input. The golden test is unchanged. | `verify.sh all` | C2b (22 emits `domain`), C5, C6 |
| **C9** Reference: `entra-signin`, `workflow-audit`, `azure-activity` | as C5 | `scripts/data_model/reference/…`, those sources' `*.expect.json` | `--check` is clean; the drift check and schema pass | `verify.sh data` | C5 |
| **C10** `entra-signin` (3002) | `rust-pipeline-engineer` | `crates/sentinel-normalise/src/entra_signin.rs` | Every `entra-signin` vector matches; lookup closure test | `verify.sh all` | C6, C9 |
| **C11** `azure-activity` (the first 6003; `src_endpoint: {}`; `cloud_resource` observable) | `rust-pipeline-engineer` | `src/azure_activity.rs`; `scripts/synthetic/class_examples.py` and a new example `schemas/udm/v2/examples/event-api-activity-no-source.json` (`src_endpoint: {}`), listed in `crates/sentinel-core/tests/udm_contract.rs` `EXAMPLES`, which fails on an unlisted file | Every vector matches. `edge-invalid-ip` and a null `callerIpAddress` give `{}`, with the value in `unmapped` when present. The ADR 0011 assertions hold. The new example round-trips unchanged in both mirrors' example tests (`opencti-integrator` confirms the Python side) and validates against the schema. | `verify.sh all` | C2b, C6, C9 |
| **C12** `workflow-audit` (6003) | `rust-pipeline-engineer` | `src/workflow_audit.rs` | Every vector matches; lookup closure test | `verify.sh all` | C6, C9 |
| **C13** Reference: `m365-audit`, `web-proxy` | as C5 | `scripts/data_model/reference/…`, `*.expect.json` | As C9 | `verify.sh data` | C5 |
| **C14** `m365-audit` (6006 and 6003; `url` observable; `ip_strip_port`) | `rust-pipeline-engineer` | `src/m365_audit.rs` | Every vector matches, including `edge-ip-with-port` and `edge-unknown-operation` | `verify.sh all` | C2b, C6, C13 |
| **C15** `web-proxy` (4002; `domain` and `url` observables) | `rust-pipeline-engineer` | `src/web_proxy.rs` | Every vector matches, including `edge-connect-tunnel` and `edge-no-endpoint`. URL scheme and path parsing is unit-tested on hostile input, with no backtracking regex. | `verify.sh all` | C2b, C6, C13 |
| **C16** Reference: `pgaudit`, `macos-eslogger` | as C5 | `scripts/data_model/reference/…`, `*.expect.json` | As C9 | `verify.sh data` | C5 |
| **C17** `pgaudit` (6005; the CSV `message` parser) | `rust-pipeline-engineer` | `src/pgaudit.rs` | Every vector matches. Parser tests cover: an unterminated quote (Malformed), fewer than eight fields (Malformed), `""` escapes, and a 1 MB statement (linear time). | `verify.sh all` | C6, C16 |
| **C18** `macos-eslogger` (1007, 1001) | `rust-pipeline-engineer` | `src/macos_eslogger.rs` | Every vector matches. `wait_exit_status` is tested on signal and normal exits. | `verify.sh all` | C6, C16 |
| **C19** Close-out | `rust-pipeline-engineer` (gate, benches); architect (docs) | `tests/vectors.rs` (`PENDING` must be empty), `crates/sentinel-normalise/benches/` (criterion, one realistic vector per kind plus a 1 MB string; baseline under `benches/baseline/`, as plan 0007 §8.3 says), `docs/architecture.md`, this plan's Status | The gate fails if any vector is still `TODO-part-2` or any source is still pending | `verify.sh all` | C7, C8, C10–C12, C14, C15, C17, C18 |

**The C2b changelog entry** in `udm.schema.json` `$comment` (wire-contract tightening rule) says:
- **the date**, and **what was narrowed**: `event_entity_unresolved`. An event observable resolved
  to any entity with the same `observable_type_id` and `key`. It now resolves only to one whose
  `type` is the one its (`name`, `type_id`) derives through `entity-observable-types.json`, with the
  same `observable_type_id` and `key`;
- **the evidence that every in-repository producer conforms**:
  - no committed bundle, scenario, example or fixture carries a `domain`, `url` or
    `cloud_resource` entity (Grep for `"type": "domain"`, `"url"` and `"cloud_resource"` over every
    `.json` and `.ndjson` file: none);
  - in every committed bundle (`incident-bundle.json`, `incident-message.json`,
    `ws-to-dc-credential-theft`), the only type 1 observable name is `device.hostname` and the only
    type 10 name is `win_service.name`;
  - no producer emits those entity types yet: `sentinel-normalise`, `reference_scenario.py` and
    `class_examples.py`;
  - no consumer outside this repository reads v2;
- **the rollout order**: `sentinel-core` integrity and `sentinel-eval`, then `sentinel_udm`
  (analysis, connector), all in the C2b commit; then the producers C8, C11, C14 and C15.

**The known-threat catalogue.** `crates/sentinel-fingerprint/tests/catalogue.rs` fails when a newly
registered kind makes a threat's sources fully supported. That is intended. The step that
registers the kind then flips `rust_normaliser` in three places, on the same branch before merge:
- `schemas/threats/known-threats.v1.json` (`rust-pipeline-engineer`);
- `known.rs` (`rust-pipeline-engineer`);
- `sentinel_udm/threats.py` (`opencti-integrator`).

**The session fields (2026-12-04; plan 0007 ADR 0013 §2, contract-guardian M1 and L4).** Plan 0007's
sequence engine (P3) joins a logon to later activity in the same logon session. The logon IDs are in
`unmapped` today, so this is a mapping change under this plan, not a plan 0007 normaliser edit.
- **The change.** Folded into C3 if C3 has not merged. Otherwise a follow-up step C3a with the same
  owner (the lead), reviewer and gate.
  - In `windows-security.yaml`:
    - 4624 (`logon`) and 4634 (`logoff`): `{from: winlog.event_data.TargetLogonId, to: session.uid,
      transform: truthy}`;
    - 5140 (`share_access`): `{from: winlog.event_data.SubjectLogonId, to: actor.session.uid,
      transform: truthy}`.
  - The 4624 entry goes outside the shared `&logon_fields` anchor. A 4625 failed logon opens no
    session, so whatever it carries there stays in `unmapped`.
    - So `logon` needs a field list of its own, the way `logon_failure` uses `extra_fields`: `logon`
      gains `extra_fields:` holding only the session entry, and keeps `fields: &logon_fields`.
      `logon_failure` keeps `fields: *logon_fields` and its own `extra_fields`, so it does not
      inherit the entry. The comment at line 70 changes to say `logon` has extra fields too.
    - `check_mappings.py` must accept and check `extra_fields` on `logon`. Today it reads
      `extra_fields` on every kind (`scripts/data_model/check_mappings.py:384`), so no code change is
      expected. C3's proving test confirms it: a wrong `to` path in `logon.extra_fields` is reported.
    - The `extra_fields` row in `data-model/v1/README.md` (line 113) already says "added after
      `fields`". C5's reference applies `extra_fields` on every kind, not only `logon_failure`.
  - The `unmapped:` comments at lines 62, 93 and 116 drop `TargetLogonId` and `SubjectLogonId`.
  - The source contract's `TargetLogonId` description (`windows-security.schema.json:128`, "Kept in
    unmapped") changes to match.
  - Both typed mirrors already have `session` on Authentication and on `actor`, so there is no
    contract change.
- **The vectors.** C3 adds `windows-security/4634-logoff-with-logon-id`, because the simulator's 4634
  has no `TargetLogonId`. C3 also adds `windows-security/edge-empty-logon-id`, where an empty value
  emits no field.
- **C5** re-derives the expected events with the session fields. `ws-to-dc-credential-theft` still
  carries the IDs in `unmapped` until C7. So C5's reproduction check allows exactly this delta, and
  no other:
  - `session.uid` on the 4624 event, and `actor.session.uid` on the 5140 event;
  - the two keys gone from `unmapped`.
- **C7** implements the change in `windows_security.rs`. In the same commit it updates the
  specification `scripts/synthetic/reference_scenario.py` and regenerates the reference scenario and
  the examples (`event-authentication.json`, `event-smb.json`, the bundle examples). Then it removes
  C5's allowance.
- **Proving tests.**
  - In `tests/vectors.rs` (C7), every `windows-security` 4624, 4634 and 5140 vector whose input
    carries a non-empty logon ID emits the session field, and no other vector does. This is detection
    auditor finding F-c: plan 0007 counts an absent join field, but the normaliser must not cause one.
  - The `synthetic repro` gate passes on the regenerated files.
  - contract-guardian reviews the mapping at C3 (or C3a). detection-auditor confirms
    `/eval-detections` at C7, as for every C7 change.
- **Order.** Plan 0007 P3 cannot merge before C7 has merged with this change (plan 0007 §10).

**Fingerprint ingest tests.** After C8, `sentinel-fingerprint`'s ingest tests may switch from the
reference-scenario records to the v1 vectors. This is optional and owned by
`rust-pipeline-engineer`.

### The step D gate: where it lives
It has two layers.

**`cargo test` (step C4): `crates/sentinel-normalise/tests/vectors.rs`.** This is the gate the M1
precondition asks for. It runs under `verify.sh rust`. For every vector it:
1. checks lineage: `id == log_id(index, document id)` from `subject`;
2. normalises the input file's text with `Registry::with_defaults()`;
3. for a `dead_letter` expectation, compares the kind. The reason must contain no string value from
   the input's `data` that is at least 8 characters long;
4. for an event expectation with exact OCSF, requires JSON equality, and `raw_data` equality byte
   for byte;
5. for every `Ok` output, exact or not yet written:
   - it validates against `#/$defs/ocsf.Event`;
   - it round-trips through `OcsfEvent`;
   - `type_uid` follows its rule;
   - no observable has an empty value or `type_id` 0;
   - `metadata.log_name` is the subject's index, and `metadata.original_event_uid` is the input `id`;
   - the ADR 0011 §4 assertions hold. In short: `{}` appears only as `src_endpoint` on 6003, 6005
     and 6006, and only when the source address is absent, `null`, empty or invalid; an endpoint
     with no identifying attribute, or a 4002 with neither endpoint, appears only where ADR 0011
     §4 names it; `actor: {}` never appears; every 1001 and 1007 event has a non-empty `actor`,
     and every 1001 a `device`; every 4003 has `src_endpoint.hostname`; a 201004 has no `actor`
     only when the record names none. The test keeps a small table of each source's address
     fields to check the conditions;
6. for each source, pads the first realistic input past 4 MiB and expects Oversized;
7. fails on `TODO-part-2` for any source not in a `PENDING` list. The list starts with all nine
   sources, shrinks with each source step, and must be empty at C19.

**`verify.sh data` (step C5): the `data-model` gates.** These sit beside the existing
`data-model vectors` and `data-model mappings` gates:
- `data-model expected`: `derive_expected.py --check`, which re-derives every expected event from the
  mappings and inputs;
- the OCSF drift check over every expected event: `check_ocsf_profile.check_event`, called for each
  `ocsf` object. Today's drift check misses them, because they sit one level down in the expect
  files.

### Review points
| Reviewer | At | Checks |
|---|---|---|
| `contract-guardian` | C2 | The observable-type table: schema artefact, both mirrors, generators and examples in one commit, additive; the example names match the mappings |
| `contract-guardian` | C2b | The resolution tightening: all three checkers in one commit, a mutation test on each side, the changelog entry and its evidence, the docs |
| `detection-auditor` | C2b | `sentinel-eval validate` and `/eval-detections` unchanged on the committed corpus |
| `contract-guardian` | C3 | The `auth_protocol` mapping change, the entity type IDs, the Sysmon 22 and web-proxy endpoint rules, the README rules |
| `contract-guardian` | C4 | The gate satisfies M1 |
| `contract-guardian` | C5, C9, C13, C16 | The hand check of one expected event per kind |
| `contract-guardian` | C11 | The first 6003, and the ADR 0011 looser spots |
| `contract-guardian` | C19 | Final: every class against the schema and OCSF |
| `security-reviewer` | C6 | Dispatch, the unmapped walker on deep and hostile input (escaped keys, no collision), no kind echoed in reasons |
| `security-reviewer` | C15 | URL parsing |
| `security-reviewer` | C17 | The CSV parser: linear time, bounded |
| `security-reviewer` | C19 | Final: error texts and `Debug` redaction of every new raw struct |
| `detection-auditor` | C7, C8 | `/eval-detections` unchanged against the develop baseline, since fingerprints read these classes |

Verdicts go in the merge commits, as the original Review row says.

### Open questions (not decided here)
- **A1. Who owns the Python reference (C5, C9, C13, C16)?** No agent's scope covers
  `scripts/data_model/`. The owner must not be `rust-pipeline-engineer`. The recommendation is
  `opencti-integrator`: it works in Python and knows `sentinel_udm`. That needs a scope extension
  to `scripts/data_model/reference/`, which the lead decides. The lead can also do it.
  **Decided (2026-12-04):** the lead owns it and delegates each step to a general-purpose agent
  that never reads the Rust step's branch, so the reference stays independent of the code it
  checks. No agent's scope changes.
- **A2. Should 7045's installing account become `actor.user`?** Winlogbeat may carry the event's
  security user (for 7045, the account that installed the service). This session could not check
  the Winlogbeat field names against a pinned source. Until it is decided, any such field goes to
  `unmapped` (decision 9). Mapping it is a source-contract and mapping change; it narrows the
  ADR 0011 looser spot.
- **A3. Should Sysmon 3 `Protocol` stay `otherwise: Malformed`?** An unknown protocol dead-letters
  the record. That conflicts with the README rule that a known kind is never dead-lettered for an
  odd value, and `golden.rs` pins it (`icmp`). The alternative: keep `protocol_name`, leave
  `protocol_num` unset, keep the value in `unmapped`. Step C keeps today's behaviour;
  `contract-guardian` should decide.
- **A4. Can a pgaudit `remote_host` that is a host name, or `[local]`, set `src_endpoint.hostname`?**
  Today it goes to `unmapped`, and `src_endpoint` is `{}`. This is not decided.
- **A5. Should a `domain` entity and a `host` entity with the same key be linked in correlation?**
  This is for plan 0007's entity stage (ADR 0012 Consequences).
- **A6. When should the closed Rust `*_id` types be revisited?** When a Rust producer other than the
  normaliser emits activity events, or when `sentinel-core` consumers need typed matching.
- **A7. Should the observable `name` grammar for arrays be made regular?** Today
  `process.file.hashes` stops at the array, `answers.rdata` goes into its elements, and only
  `resources[0].uid` has an index (ADR 0012 §3). Resolution never reads the two names without an
  index, because their `type_id`s (8, 2) belong to one entity type each. Changing them is a mapping
  change, and `process.file.hashes` is in the reference scenario's committed output.
- **A8. Should `event-dns.json` follow `sysmon.yaml` in full?** Beyond `src_endpoint.hostname`
  (C2), the example differs from the mapping: activity 2 Response where the mapping says 6 Traffic;
  `answers[0].rdata` written `::ffff:203.0.113.25`, where `sysmon_query_results` gives `203.0.113.25`
  with type A; no `answers.rdata` observable; and `winlog.provider_name` in `unmapped`, which the
  mapping consumes. The examples are schema examples, not vectors, so the gate does not catch this.
  The recommendation is to fix all of it in the C2 examples work.
  **Decided (2026-12-04, lead):** fix all of it in C2; the mapping is authoritative.
- **A10. Should `WorkstationName` `-` be absent?** 4624 and 4625 copy `WorkstationName` into
  `src_endpoint.hostname` unconditionally (`windows_security.rs:182`, `windows-security.yaml:52`).
  Windows writes `-` there for "none", as it does for `IpAddress` and `IpPort`, which `ip_or_dash`
  and `port_or_dash` already treat as absent. A `-` hostname is the source's placeholder presented as
  data, and it satisfies `at_least_one`, so ADR 0011 §4 cannot catch it. The recommendation is a
  `copy_or_dash` transform in C3 and C7, with a vector; no committed vector has a `-` workstation.
- **A9. Do OCSF 1.10.0 child-class `constraints` replace the parent's or add to them?** ADR 0011
  assumes they add, so 4002 is held to `network`'s `at_least_one` as well as its own. The pinned
  files do not say. If they replace, the 4002 looser spot goes.
  **Decided (2026-12-04, lead):** keep the stricter reading (they add) until a pinned source says
  otherwise. It can only list a spot that turns out not to be loose, never miss one.
- **Lead decisions on the review revision (2026-12-04).** C2b's match keeps `observable_type_id`
  alongside the derived entity type and key, so the change stays a pure tightening. The endpoint
  looser spots found in the revision (`port`, `os` and `location` outside `at_least_one`) stand in
  ADR 0011 §4. C8 depends on C2b, because Sysmon 22 emits a type 1 `domain` observable.

## Status
- **Built:** step A (schema, Rust core, examples), A2 (Python mirror), B part 1 (source contracts,
  mappings, raw vectors, `check_vectors.py`, `check_mappings.py`), D0 (dataset check and report),
  and `source_time` (UTC conversion) used by the Windows normalisers.
- **Built, step C1 (2026-12-04):** on branch `chore/plan-0006-C1`, commit `c078e6f`.
  - The vectors were regenerated with the develop envelope. Only `subject` changed, in 137 inputs.
  - `check_vectors.py` gained the lineage check: the subject's index is `logs-<source>-YYYY.MM.DD`,
    dated by the record's `time`, and `id == log_id(index, document id)`.
  - A second `gen_vectors.py` run changes nothing. `scripts/verify.sh all` passed.
- **Built, step C2 (2026-12-04):** on branch `feat/plan-0006-C2`. `schemas/udm/v2/entity-observable-types.json`, both mirrors' tables and `entity_type_of_observable` with drift tests, `check_mappings.py` refusing `pending` and non-deriving entries, the generators reading the file, four examples regenerated (DNS in full, A8), the five `pending` mapping `type_id`s set. Additive; `udm_version` stays 2. contract-guardian approved; `verify.sh all` passes.
- **Built, step C2b (2026-12-04):** on branch `feat/plan-0006-C2b`. Resolution on (derived entity type, `observable_type_id`, key) in `sentinel-core` integrity, `sentinel-eval` validate and its score helper, and `sentinel_udm` integrity, through one resolution key per side; the mutation tests the row names on both sides; the `udm.schema.json` changelog entry with its evidence; `reference_scenario.py` de-duplicates observables on the same identity (output unchanged). A tightening; `udm_version` stays 2. contract-guardian approved with fixes, applied; `verify.sh all` passes. Producers of `domain`, `url` and `cloud_resource` (C8, C11, C14, C15) are now unblocked on this count.
- **Not started:** B part 2 (expected OCSF for each event vector), C2b–C19 (the resolution
  tightening, the normalisers for the seven new sources and the `delta` changes), D (the
  `data-model` gate), reviews.
- **Designed, not built (2026-12-04):** the step C decisions and the work breakdown C1–C19 with
  C2b (see "Amendment (2026-12-04): step C decisions").
  - B part 2 is now steps C5, C9, C13 and C16 (the independent Python reference).
  - D is now steps C4 (`cargo test`) and C5 (`verify.sh data`).
  - The M1 precondition is met by C4 merging before any new class is emitted.
  - ADR 0011 and ADR 0012 are Proposed. `contract-guardian` reviewed them with plan 0006's
    amendment ("approve with fixes"). The fixes are in: resolution on the derived entity type
    (C2b), the full list of looser spots, the observable `name` grammar, injective unmapped keys,
    and the rollout order.
  - Open questions A1–A9 are listed in the amendment; A1 is decided.
- **Notes for step C** (written before the amendment; decisions 6 and 7 settle the last two):
  - The eslogger `rename` destination goes in `file`. OCSF `file_result` is not in the profile, so
    the source is kept in `unmapped` and `raw_data`.
  - The existing Rust normalisers require `ProcessGuid` (Sysmon 1) and `IpPort` (Windows Security
    4624). The data-model v1 vectors omit both, so today those vectors do not normalise. Step C
    decides which side is right: make the fields optional in Rust, or add them to the vectors.
    Until then `sentinel-fingerprint`'s ingest tests use the reference-scenario records.
  - `AuthenticationPackageName` is looked up exactly (case-sensitive), as
    `mappings/windows-security.yaml` says, so `ntlm` maps to Other (99). Windows writes `NTLM`.
    Making the lookup case-insensitive is a mapping change; decide it in step C with
    contract-guardian.
