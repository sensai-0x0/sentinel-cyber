# Schema files and how they are validated

This page walks through every schema file in the repository, says what validates it, and lists the
examples. The meaning of each type is in [`data-model.md`](data-model.md). Read that first.

## 1. The files

| File | Standard | What it defines | Source of truth for |
|---|---|---|---|
| `schemas/udm/v2/udm.schema.json` | JSON Schema 2020-12 | Every canonical-model type, one `$defs` entry each | The canonical model (AGENTS.md invariant 8) |
| `schemas/bus-topology.v2.json` | Plain JSON (not a JSON Schema) | The RabbitMQ topology: vhost, exchanges, queues, routing keys, headers, dead-letter headers, users | The bus. Mirrored by `crates/sentinel-bus` and `sentinel_udm.bus` |
| `schemas/udm/v2/entity-observable-types.json` | Plain JSON | The OCSF observable type (`type_id`, caption) of each entity type, and the observable names where a `type_id` is shared (ADR 0012) | Which entity type an observable names. Mirrored by `sentinel_core::udm::OBSERVABLE_TYPES` and `sentinel_udm.OBSERVABLE_TYPES`; read by `check_mappings.py` and the generators |
| `data-model/v1/sources/<source>.schema.json` | JSON Schema 2020-12 | The input contract for one source: what the CloudEvent `data` must hold | That source's input only |
| `data-model/v1/mappings/<source>.yaml` | `sentinel-mapping/v1` (YAML, defined in `data-model/v1/README.md`) | How each record kind of a source becomes OCSF | That source's mapping only |
| `schemas/udm/v2/examples/*.json` | Canonical model | One valid example per type | Nothing. Generated; see section 5 |

Area rules: `schemas/AGENTS.md`. Contract rules: `.agents/rules/wire-contract.md`.

## 2. `schemas/udm/v2/udm.schema.json`

### Top level

| Key | Content |
|---|---|
| `$schema` | `https://json-schema.org/draft/2020-12/schema` |
| `$id` | The schema's identifier. Not fetched at run time. |
| `title`, `description` | The description holds the **dispatch rule** (`data-model.md`, section 3) and the open/closed rule. |
| `$comment` | The **changelog**. Every additive change adds a sentence here. Every in-place tightening adds an entry with its date, what was narrowed, the evidence that every in-repository producer conforms, and the rollout order (`.agents/rules/wire-contract.md`). |
| `$defs` | One entry per type. There is no root type: validate with `{"$ref": "#/$defs/<Type>"}`. |

### Conventions inside `$defs`

| Pattern | Where | Why |
|---|---|---|
| `"additionalProperties": false` | Sentinel-owned objects (`Entity`, `IncidentBundle`, `AnalysisNote`, `Scenario`, …) | Closed: an unknown field is an error. |
| `"unevaluatedProperties": false` with `allOf` | `RawRecord`, `IncidentMessage` | Closed, while reusing `cloudevents.Envelope`. `additionalProperties` would not see properties declared in the other `allOf` branch. |
| No `additionalProperties` | OCSF objects and classes, `stix.Indicator` | Open: further OCSF or STIX attributes are allowed. |
| `allOf: [BaseEvent, {…}]` | Every event and finding class | The class adds its required attributes and pins `class_uid`, `category_uid` and the `activity_id` enum. |
| A `metadata` overlay inside a class | Every event and finding class | Narrows `metadata.uid` to `EventId`, `FindingId` or `IncidentId` for that class. |
| `oneOf` | `ocsf.Event` | Exactly one event class matches, chosen by `class_uid`. |
| `if` / `then` | `AnalysisNote.analyst` | `model` is required when `kind` is `agent`. |
| `anyOf` with `required` | `ExpectedIncident`, `Scenario.files` | At least one of `event_refs` / `raw_refs`; at least one of `raw` / `events`. |
| `contains` with `minContains: 1, maxContains: 1` | `ocsf.Metadata.labels`, `stix.Indicator.labels` | Exactly one origin label among any others. |

Enums on OCSF `*_id` attributes list only values that exist in OCSF 1.10.0. OCSF defines 0
(Unknown) and 99 (Other) for every `*_id` enum. The drift check (section 4) proves each listed
enum is a subset of the OCSF enum.

What the schema does not check, and who does:

| Rule | Checked by |
|---|---|
| `type_uid = class_uid * 100 + activity_id` | Integrity (`type_uid_mismatch`), `check_ocsf_profile.py`, `process_dataset.py` |
| `category_uid` matches `class_uid` | `check_ocsf_profile.py`, `process_dataset.py` |
| An attribute is a real OCSF attribute for its class | `check_ocsf_profile.py` |
| References resolve inside a bundle | Integrity (`check_integrity`) |
| A raw record's `id` derives from its `subject`; an event's `metadata.uid` from its `original_event_uid` | `sentinel-eval validate` |
| `time` and `time_dt` are the same instant | `process_dataset.py` (`event-time-disagrees-with-time-dt`) |

## 3. `schemas/bus-topology.v2.json`

This file is data, not a JSON Schema. Both mirrors include it in their tests and assert that their
constants equal it.

| Key | Value |
|---|---|
| `topology_version` | `"2"` |
| `vhost` | `sentinel` |
| `content_type` | `application/cloudevents+json; charset=utf-8` |
| `headers` | `x-udm-version` (the `udm_version`), `traceparent`, `tracestate` |
| `queue_defaults` | Quorum queues, delivery limit 5, manual ack after the output is confirmed |
| `dead_letter_headers` | The headers on a dead letter the pipeline publishes itself, and when to trust them (below) |
| `stages` | The three stages (below) |
| `users` | Each service user's publish and consume permissions (below) |

Stages (every dead-letter exchange is `fanout`):

| Stage | Exchange (topic) | Routing key | Payload | Publisher | Queue (bindings) → consumer | Dead letter |
|---|---|---|---|---|---|---|
| raw | `sentinel.raw` | `raw.<source_type>` | `RawRecord` | simulator | `sentinel.raw.normalise` (`raw.#`) → pipeline | `sentinel.raw.dlx` → `sentinel.raw.dead` |
| incidents | `sentinel.incidents` | `incident.<severity>` (`medium`, `high`, `critical`) | `IncidentMessage`, type `incident.correlated.v2` | pipeline | `sentinel.incidents.analysis` (`incident.*`) → analysis | `sentinel.incidents.dlx` → `sentinel.incidents.dead` |
| analysed | `sentinel.analysed` | `incident.<severity>` | `IncidentMessage`, type `incident.analysed.v2` | analysis | `sentinel.analysed.opencti` (`incident.high`, `incident.critical`) → connector | `sentinel.analysed.dlx` → `sentinel.analysed.dead` |

`users` gives each service's least privilege: the simulator publishes to `sentinel.raw` only, and
so on. The pipeline also publishes to `sentinel.raw.dlx`, and it is the only user that publishes to
any dead-letter exchange. Quorum-queue arguments cannot change in place: a change here needs a
migration plan.

`dead_letter_headers` (ADR 0009 §6, plan 0007 P6a) names the headers on a dead letter that the
pipeline publishes itself to `sentinel.raw.dlx`, with the original body.

| Header | Value |
|---|---|
| `x-sentinel-dead-letter-kind` | `unsupported`, `unsupported_version`, `malformed`, `oversized`, `poison`, `internal_error` or `unpublishable` |
| `x-sentinel-dead-letter-reason` | `<kind>: <text>`, where `<text>` is the reason (`DeadLetterReason`'s `Display`). For `unpublishable`, `<text>` is the original kind, for example `unpublishable: malformed`. At most 256 bytes of UTF-8. |
| `x-sentinel-dead-letter-stage` | The pipeline stage that rejected the record: `classify`, `normalise` or `worker` |

The values name kinds, header names, sizes, field paths and validated keys (such as a source-type
key), and numbers such as an event id. They never echo a body, a header value or a panic payload.
`crates/sentinel-bus/tests/dead_letter_contract.rs` checks that they equal what `sentinel-pipeline`
produces.

**When to trust them.** When the broker dead-letters a message itself (delivery limit, reject,
expiry), it keeps every original header and property, including any `x-sentinel-*` header a
producer set. It only adds `x-death` and `x-first-death-*`/`x-last-death-*`. So these headers are
authoritative only when the message has **no `x-death` header and** its AMQP `user_id` property is
`pipeline`. RabbitMQ validates `user_id` against the connection's user. On any other message they
are untrusted. Both mirrors implement the rule as `dead_letter_headers_authoritative`.
The rule holds only while no user on the `sentinel` vhost carries the `impersonator` tag (RabbitMQ
skips the `user_id` check for it) and the pipeline's broker user is named exactly `pipeline`. Another
name fails safe, since nothing is then trusted, but it voids the rule.

State today: the topology is declared and tested. No service publishes or consumes yet.

## 4. `data-model/v1/sources/<source>.schema.json`

One contract per `sentinelsourcetype`. Nine exist:

| Source | Title (as in the file) |
|---|---|
| `azure-activity` | Azure Activity Log record, Administrative category, diagnostic export |
| `entra-signin` | Microsoft Entra ID sign-in record, Azure Monitor diagnostic export |
| `m365-audit` | Microsoft 365 Unified Audit Log record |
| `macos-eslogger` | macOS Endpoint Security message, eslogger JSON |
| `pgaudit` | PostgreSQL jsonlog record with pgaudit |
| `sysmon` | Sysmon (Windows or Linux) record, Winlogbeat shape |
| `web-proxy` | forward-proxy access log record (JSON) |
| `windows-security` | Windows Security auditing record, Winlogbeat shape |
| `workflow-audit` | business application audit record (JSON) |

Rules every contract follows (`data-model/v1/README.md`, "Input contracts"; the first four are
checked by `check_vectors.py`):

| Rule | Why |
|---|---|
| `$schema` is JSON Schema 2020-12. | One dialect everywhere. |
| `$id` ends with `/data-model/v1/sources/<source>.schema.json`. | The file names itself. |
| `title` starts with `<source>: `. | Readable output. |
| `description` is present and states where the simulator differs from the vendor. | Documented deviations. |
| Only the discriminator's inputs are required at the top level. The rest is required inside `if <kind> then <record>`. | An unknown kind still validates, so it dead-letters as `Unsupported`, not `Malformed`. |
| `required` lists only what the mapping needs. | Vendors omit fields. |
| `additionalProperties` is never `false`. | Vendors add fields. Unknown fields go to `unmapped`. |
| `null` in an optional field means absent. | Vendor exports write nulls. |
| No per-field length limits. | The 4 MiB record limit bounds the whole record. |
| A field whose value only the mapping checks (an IP address, a Windows `LogonType`) has no type. | A bad value goes to `unmapped`; it does not make the record `Malformed`. |

`check_vectors.py` uses a small stdlib validator. It supports only this keyword set: `$ref`
(local only), `$defs`, `type`, `enum`, `const`, `required`, `properties`,
`additionalProperties`, `items`, `minItems`, `maxItems`, `minLength`, `maxLength`, `pattern`,
`minimum`, `maximum`, `minProperties`, `maxProperties`, `allOf`, `anyOf`, `oneOf`, `not`, `if`,
`then`, `else`, plus annotations. Any other keyword is an error, so a contract never relies on a
keyword the check would ignore. `format` is not supported.

`process_dataset.py` validates `data` against the same contracts with the `jsonschema` package
(Draft 2020-12).

## 5. Examples (`schemas/udm/v2/examples/`)

Every type has a valid example, and both test suites parse, round-trip and validate every file.
The examples are generated. Never edit one by hand: change the generator and re-run it. The
`synthetic repro` gate fails if the files on disk differ from a fresh run.

| File | Type | Content | Defined in (written by `reference_scenario.py`) |
|---|---|---|---|
| `raw-record.json` | `RawRecord` | Sysmon 1, the first raw record of the reference scenario | `reference_scenario.py` |
| `event-process-launch.json` | `ocsf.Event` 1007 / 1 Launch | Sysmon 1 | `reference_scenario.py` |
| `event-network-open.json` | `ocsf.Event` 4001 / 1 Open | Sysmon 3 | `reference_scenario.py` |
| `event-process-open.json` | `ocsf.Event` 1007 / 3 Open | Sysmon 10 | `reference_scenario.py` |
| `event-authentication.json` | `ocsf.Event` 3002 / 1 Logon | Security 4624 | `reference_scenario.py` |
| `event-smb.json` | `ocsf.Event` 4006 / 99 "Share Access" | Security 5140 | `reference_scenario.py` |
| `event-windows-service.json` | `ocsf.Event` 201004 / 1 Create | Security 7045 | `reference_scenario.py` |
| `event-file-create.json` | `ocsf.Event` 1001 / 1 Create | Simulator-shaped record | `class_examples.py` |
| `event-http.json` | `ocsf.Event` 4002 / 3 Get | Simulator-shaped record | `class_examples.py` |
| `event-dns.json` | `ocsf.Event` 4003 / 6 Traffic | Simulator-shaped record | `class_examples.py` |
| `event-api-activity.json` | `ocsf.Event` 6003 / 1 Create | Simulator-shaped record | `class_examples.py` |
| `event-datastore.json` | `ocsf.Event` 6005 / 4 Query | Simulator-shaped record | `class_examples.py` |
| `event-file-hosting.json` | `ocsf.Event` 6006 / 2 Download | Simulator-shaped record | `class_examples.py` |
| `event-authentication-entra.json` | `ocsf.Event` 3002 / 1 Logon | Simulator-shaped Entra sign-in | `class_examples.py` |
| `entity.json` | `Entity` | The host `dc01.corp.example` | `reference_scenario.py` |
| `stix-indicator.json` | `stix.Indicator` | The first indicator of the reference scenario | `reference_scenario.py` |
| `detection-finding.json` | `ocsf.DetectionFinding` | One finding of the reference scenario | `reference_scenario.py` |
| `incident-finding.json` | `ocsf.IncidentFinding` | The reference incident | `reference_scenario.py` |
| `analysis-note.json` | `AnalysisNote` | The first analysis note | `reference_scenario.py` |
| `incident-bundle.json` | `IncidentBundle` | The ideal output for the reference scenario. Also the harness's golden prediction. | `reference_scenario.py` |
| `incident-message.json` | `IncidentMessage` | The bundle in its CloudEvents envelope | `reference_scenario.py` |
| `scenario.json` | `Scenario` | The reference scenario's ground truth | `reference_scenario.py` |

`class_examples.py` shows the shape of each class added by plan 0006. The mappings in
`data-model/v1/mappings/` may refine field choices; when they do, these examples change with them.
For example, the DNS example uses activity 2 (Response) while the Sysmon 22 mapping uses
activity 6 (Traffic).

The reference scenario itself is in `siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/`
(`raw.ndjson`, `events.ndjson`, `entities.ndjson`, `indicators.ndjson`, `scenario.json`). The same
generator writes it. `events.ndjson` is the expected normalisation of `raw.ndjson`, and
`sentinel-normalise` must reproduce it byte for byte.

## 6. Validators

| Tool | Checks | Against | Run by |
|---|---|---|---|
| `sentinel-eval validate` (Rust, `crates/sentinel-eval`) | Classifies each object by the dispatch rule; validates it against its `$def` with formats on; parses it into the Rust type; re-derives deterministic IDs (raw record from `subject`, event from `original_event_uid`); runs `check_integrity` on bundles and on the bundle inside an `IncidentMessage`; cross-checks scenario directories (listed files exist, no ID twice, references resolve) | `udm.schema.json`, compiled into the binary | gate `udm validate`; `.claude/hooks/validate-data.sh` on write |
| `crates/sentinel-core/tests/udm_contract.rs` | Round trip and schema validation of every example and scenario line; open and closed objects; mutations; the observable-type table | `udm.schema.json`, `entity-observable-types.json` | gate `cargo test` |
| `packages/sentinel-udm/tests/` | Drift between Python models and the schema; round trip; IDs; integrity; bus; the observable-type table | `udm.schema.json`, `bus-topology.v2.json`, `entity-observable-types.json` | gate `pytest udm` |
| `scripts/check_ocsf_profile.py` | Schema: every OCSF-backed `$def` names only real attributes, correct `class_uid`, enum subsets. Data: every OCSF object uses only attributes defined for its class (with profiles and the Windows extension), valid enum values, `type_uid` and `category_uid` arithmetic, real observable `type_id`s, `metadata.version` 1.10.0 | `.cache/ocsf/1.10.0/` | gate `ocsf drift` |
| `scripts/data_model/check_vectors.py` | Every source has a contract, a mapping header and vectors (at least one realistic, edge, `Malformed` and `Unsupported` case); every input is a `RawRecord` for its source under 1 MiB; event and `Unsupported` cases pass the contract, `Malformed` ones fail it; a padded Oversized case can be built | `data-model/v1/sources/` | gate `data-model vectors` |
| `scripts/data_model/check_mappings.py` | Every class, activity, `type_uid`, status, target path, profile, lookup value, transform and entity type in each mapping | `.cache/ocsf/1.10.0/` | gate `data-model mappings` |
| `scripts/data/process_dataset.py` | `RawRecord`, `ocsf.Event`, `Entity` and `stix.Indicator` with `jsonschema` Draft 2020-12; raw `data` against the source contract; base-event arithmetic | `udm.schema.json`, `data-model/v1/sources/` | gate `dataset tools` |

`sentinel-eval` reads the schema with `include_str!`, so it embeds the copy it was built with.
`cargo run` rebuilds it after a schema change. A stale `target/debug/sentinel-eval` binary does not.

The validate-data hook checks any `.json` or `.ndjson` written under `siem/`, `threat-intel/` or
`schemas/udm/` (it skips `*.schema.json`). It does not cover `data-model/`.

## 7. Commands

These are the commands `scripts/verify.sh` and the scripts' own usage lines give. Run them from
the repository root.

```bash
# Canonical-model data: schema, Rust types, lineage, integrity, scenario cross-checks.
cargo run -q -p sentinel-eval -- validate schemas/udm/v2/examples siem/incoming threat-intel/incoming

# OCSF drift. The first run clones the pinned OCSF release into .cache/ocsf/ (needs network).
scripts/fetch-ocsf.sh
python3 -I scripts/check_ocsf_profile.py

# The normalisation layer (gates `data-model vectors` and `data-model mappings`).
python3 -I scripts/data_model/check_vectors.py
uv run --isolated --no-project --with pyyaml -- python scripts/data_model/check_mappings.py
```

`scripts/fetch-ocsf.sh` pins both the OCSF version and the commit of its release tag. If the tag
has moved, it fails rather than trusting the new content. Upgrading OCSF is a deliberate change:
bump both, run the drift check, adjust the profile, and treat it as a non-additive model change
(new `schemas/udm/v<N+1>/`).
