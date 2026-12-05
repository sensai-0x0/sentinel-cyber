# The data model

This is the most important page in the guide. Every component reads or writes the canonical
model, and two languages must agree on it exactly. Read it before you change any record shape,
ID, timestamp or reference.

Decisions behind it: ADR 0003 (one model, the incident as a closed collection, deterministic IDs,
origin) and ADR 0006 (the model built on industry standards). Rules: `.agents/rules/wire-contract.md`
and `.agents/rules/data.md`.

## 1. Two layers

| Layer | Where | What it is | Source of truth for |
|---|---|---|---|
| **Canonical model** | `schemas/udm/v2/udm.schema.json` | One JSON Schema 2020-12 document. Every object Sentinel handles after normalisation, plus the raw-record envelope. | Everything. AGENTS.md invariant 8. |
| **Normalisation layer** | `data-model/v1/` | Per-source input contracts, declarative mappings (`sentinel-mapping/v1`) and test vectors. | How one source's native records become canonical OCSF events. Nothing else. |

Why two layers (ADR 0006, plan 0006):

- The normaliser is the only code that understands source-native formats. Everything downstream
  speaks OCSF. So the source formats need a written contract of their own, but that contract must
  not become a second model.
- `data-model/v1/` describes **inputs** (what a source sends in the CloudEvent `data`) and the
  **mapping** to the canonical model. Its output is always `schemas/udm/v2`.
- The mappings are data, not code. They are reviewable without reading Rust, they can be diffed
  when a vendor changes a format, and they give the vectors something to test against. The Rust
  normaliser implements each mapping by hand; the mappings are never run.

The two version numbers are independent. `udm_version` is "2". The normalisation layer is "v1".

## 2. Standards and pinned versions

| Concern | Standard | Version | Where the pin lives |
|---|---|---|---|
| Events and findings | OCSF | 1.10.0 | `OcsfVersion` const in the schema; `scripts/fetch-ocsf.sh` (version and commit); `.cache/ocsf/1.10.0/version.json` |
| Threat intel | STIX | 2.1 | `stix.Indicator.spec_version` const |
| Bus and raw-record envelope | CloudEvents | 1.0 | `cloudevents.Envelope.specversion` const |
| Techniques | MITRE ATT&CK | v20.1 | `.claude/skills/attack-lookup` (offline lookup) |
| AI techniques | MITRE ATLAS | 2026.11 | `.claude/skills/atlas-lookup` (offline lookup) |
| Trace context | W3C Trace Context | `traceparent` version `00` | `cloudevents.Envelope.traceparent` pattern |
| Validation | JSON Schema | 2020-12 | `$schema` of every schema file |

The OCSF Windows extension is used for one class (Windows Service Activity, 201004).
`scripts/check_ocsf_profile.py` loads it with the core schema.

## 3. How to tell what an object is

The schema's top-level `description` states one dispatch rule. Both mirrors implement it
(`sentinel_core::udm::ObjectKind::of`, `sentinel_udm.dispatch.classify`).

| The object has | It is |
|---|---|
| `specversion` and a raw `type` | `RawRecord` |
| `specversion` and an incident `type` | `IncidentMessage` |
| `specversion` and any other `type` | An error. Never a guess. |
| `class_uid` 2004 | `ocsf.DetectionFinding` |
| `class_uid` 2005 | `ocsf.IncidentFinding` |
| any other `class_uid` | `ocsf.Event` |
| `type` = `indicator` | `stix.Indicator` |
| `incident` and `udm_version` | `IncidentBundle` |
| `id` starting `ent--` / `ana--` / `scn--` | `Entity` / `AnalysisNote` / `Scenario` |

Known difference: Rust treats any `type` that starts with `com.github.sensai-0x0.sentinel.incident.`
as an `IncidentMessage` and then fails validation. Python accepts only the two exact incident
types. Both reject the record. Aligning Rust is in the backlog (`plans/backlog.md`).

## 4. The `$defs` groups

The schema has one `$defs` entry per type. Validate a value against a type with
`{"$ref": "#/$defs/<Type>"}`.

### 4.1 Versions and identifiers

| `$def` | Value |
|---|---|
| `UdmVersion` | const `"2"` |
| `OcsfVersion` | const `"1.10.0"` |
| `Uuid` | lower-case hyphenated UUID |

Every Sentinel ID is `<prefix>--<lower-case hyphenated UUID>`. The UUID is a UUIDv5 under one
fixed Sentinel namespace (section 7).

| Prefix | `$def` | Identifies | Carried in |
|---|---|---|---|
| `log--` | `LogId` | a raw record | `RawRecord.id`; an event's `metadata.original_event_uid` |
| `evt--` | `EventId` | a normalised OCSF event | the event's `metadata.uid` |
| `ent--` | `EntityId` | an entity | `Entity.id` |
| `fnd--` | `FindingId` | a detection finding | the finding's `metadata.uid` and `finding_info.uid` |
| `inc--` | `IncidentId` | an incident | `IncidentBundle.id`; the incident finding's `metadata.uid` |
| `ana--` | `AnalysisId` | an analysis note | `AnalysisNote.id` |
| `scn--` | `ScenarioId` | a ground-truth scenario | `Scenario.id` |
| `indicator--` | `StixIndicatorId` | a STIX 2.1 indicator | `stix.Indicator.id`; `osint[].uid` |

`EvidenceRef` is any of `evt--`, `ent--`, `fnd--` or `indicator--`: what an analysis claim may
cite. An `inc--`, `ana--`, `log--` or `scn--` ID is not evidence.

Source-native identifiers (Sysmon `ProcessGuid`, record IDs, Entra correlation IDs) are data, not
Sentinel IDs. They stay in their OCSF attribute or in `unmapped`.

### 4.2 Primitives

| `$def` | Meaning |
|---|---|
| `Timestamp` | RFC 3339 UTC text: upper-case `T`, `Z`, 1 to 6 fraction digits or none, no leap seconds. Used by CloudEvents `time`, STIX times, OCSF `time_dt` and the Sentinel layer. See section 9. |
| `EpochMillis` | Integer ≥ 0. OCSF `timestamp_t`: milliseconds since the Unix epoch. |
| `Origin` | `synthetic`, `production` or `replay`. |
| `OriginLabel` | `origin:synthetic`, `origin:production` or `origin:replay`. |
| `Tlp` | `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`. |
| `TechniqueId` | ATT&CK `T####` or `T####.###`, or ATLAS with the `AML.` prefix. |
| `TacticId` | ATT&CK `TA####`, or ATLAS with the `AML.` prefix. |
| `SeverityId` | OCSF: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal, 99 Other. |
| `SentinelSeverityId` | `SeverityId` without 6. Sentinel never assigns Fatal to a finding or an incident. |
| `ForwardedSeverityId` | 4 or 5. What may reach OpenCTI (invariant 2). |
| `SourceType` | `^[a-z0-9]+(-[a-z0-9]+)*$`, e.g. `windows-security`. Same alphabet as the raw `type` segment. |
| `SafeToken` | A plain identifier, safe to write into triage reasons (analyst names and versions). |
| `ModelId` | The shape of a model identifier in an analysis note. |
| `Producer` | `{component, version}`, closed. Which component built a bundle. |

Severity order for comparisons (integrity, scoring): 0 Unknown and 99 Other rank lowest, then 1
to 6.

### 4.3 Envelope: CloudEvents 1.0

| `$def` | Use | Closed |
|---|---|---|
| `cloudevents.Envelope` | The shared shape. Not used on its own. | (abstract) |
| `RawRecord` | One source-native record, on `sentinel.raw` or read from OpenSearch. | yes (`unevaluatedProperties: false`) |
| `IncidentMessage` | An incident bundle on `sentinel.incidents` or `sentinel.analysed`. | yes |

Envelope attributes:

| Attribute | Rule |
|---|---|
| `specversion` | `"1.0"` |
| `id` | `RawRecord`: a `log--` ID. `IncidentMessage`: an `inc--` ID. |
| `source` | URI reference, not empty. |
| `type` | `com.github.sensai-0x0.sentinel.<segment>[.<segment>…].v2` (one or more segments). A raw record is `…sentinel.raw.<source type>.v2`. An incident message is exactly `…sentinel.incident.correlated.v2` or `…sentinel.incident.analysed.v2`. |
| `time` | `Timestamp` (UTC). |
| `subject` | Required on `RawRecord`. The schema says it is `<index>/<document id>`. See section 11 for the simulator difference. |
| `datacontenttype` | `application/json` or `text/plain`. `IncidentMessage`: `application/json` only. |
| `dataschema` | Optional URI. |
| `sentinelorigin` | `Origin`. Required. |
| `sentinelsourcetype` | `SourceType`. Required on `RawRecord`. Must equal the `type` segment. JSON Schema cannot compare the two, so `sentinel_core::udm::RawRecord`, the pipeline's envelope parse (dead-lettered as malformed), `sentinel_udm.cloudevents.RawRecord` and `process_dataset.py` reject a mismatch (contract F5). |
| `traceparent` | Optional W3C Trace Context: `00-<32 hex>-<16 hex>-<2 hex>`. |
| `data` | `RawRecord`: the source-native record, an object (JSON sources) or a string. `IncidentMessage`: an `IncidentBundle`. |

A raw record carries the source's own format in `data`. Never pre-normalised OCSF. Normalisation
is the code under test.

### 4.4 OCSF objects

These are OCSF 1.10.0 objects, with only the attributes Sentinel uses listed. They are open:
any other OCSF attribute is allowed and kept (section 5).

| Group | `$defs` |
|---|---|
| Metadata | `ocsf.Product`, `ocsf.Metadata` |
| Hosts and people | `ocsf.Os`, `ocsf.Device`, `ocsf.User`, `ocsf.Actor`, `ocsf.Session`, `ocsf.Location` |
| Files and processes | `ocsf.Fingerprint`, `ocsf.File`, `ocsf.Process`, `ocsf.WinService` |
| Network | `ocsf.NetworkEndpoint`, `ocsf.ConnectionInfo`, `ocsf.NetworkTraffic`, `ocsf.Url`, `ocsf.HttpRequest`, `ocsf.HttpResponse`, `ocsf.DnsQuery`, `ocsf.DnsAnswer` |
| Applications | `ocsf.Service`, `ocsf.Api`, `ocsf.Request`, `ocsf.Response`, `ocsf.ResourceDetails`, `ocsf.Database`, `ocsf.Table`, `ocsf.QueryInfo` |
| Observables | `ocsf.Observable` |
| ATT&CK and ATLAS | `ocsf.Tactic`, `ocsf.Technique`, `ocsf.SubTechnique`, `ocsf.Mitigation`, `ocsf.Attack` |
| Findings | `ocsf.Analytic`, `ocsf.RelatedEvent`, `ocsf.FindingInfo`, `ocsf.Osint` |

The Sentinel profile adds constraints to standard attributes. It never adds a new OCSF field.

| Attribute | Sentinel profile |
|---|---|
| `metadata.version` | Always `1.10.0`. |
| `metadata.uid` | Required. The deterministic ID. Each class narrows it: events `evt--`, detection findings `fnd--`, incident findings `inc--`. |
| `metadata.original_event_uid` | The `log--` ID of the raw record the event came from. |
| `metadata.labels` | Required. Holds exactly one `OriginLabel`. Other labels are allowed. |
| `metadata.profiles` | Subset of `cloud`, `datetime`, `host`, `osint`, `record_integrity`, `security_control`. |
| `metadata.log_provider` | The `sentinelsourcetype`. |
| `metadata.event_code` | The source's own event ID or code, as text. |
| `observables` | Required on every event and finding. `name` is the attribute path (e.g. `actor.user`). `value` is the normalised entity key, so every observable resolves to an `Entity`. |
| `ocsf.Technique.uid` | A base technique only (no `.###`). |
| `ocsf.SubTechnique.uid` | A sub-technique only. |
| `ocsf.Attack.version` | The matrix version: ATT&CK (e.g. 20.1) or ATLAS (e.g. 2026.11), matching the ID family. |
| `ocsf.Analytic` | `uid` is the fingerprint ID (`fp-…`), `version` its version. `type_id`: 1 Rule (sequence), 2 Behavioral, 3 Statistical, 9 Exact Data Match (atomic). |
| `ocsf.Osint.uid` | The `indicator--` ID of the STIX indicator that matched. |

### 4.5 The base event and the 11 event classes

`ocsf.BaseEvent` is OCSF `base_event` with the Sentinel profile. Required on every event:
`class_uid`, `category_uid`, `activity_id`, `type_uid`, `time`, `severity_id`, `metadata`,
`observables`. `type_uid` must equal `class_uid * 100 + activity_id`. The schema cannot check
that arithmetic, so integrity and the drift check do.

Also on the base event: `time_dt`, `start_time`, `end_time`, `status_id`, `status`, `status_code`
(the source's own result code), `status_detail` (the source's failure reason), `message`,
`device`, `actor`, `raw_data` and `unmapped`.

`ocsf.Event` is a `oneOf` over the 11 event classes below. The class names are the OCSF 1.10.0
captions, checked against `.cache/ocsf/1.10.0/events/`. The "Sources" column comes from
`data-model/v1/mappings/`. The "Rust today" column comes from `crates/sentinel-normalise`.

| `class_uid` | OCSF class | `$def` | Category | Required beyond the base | Sources (record kinds) | Rust today |
|---|---|---|---|---|---|---|
| 1001 | File System Activity | `ocsf.FileActivity` | 1 System Activity | `file` | `sysmon` 11; `macos-eslogger` create | none |
| 1007 | Process Activity | `ocsf.ProcessActivity` | 1 System Activity | `process`, `device` | `sysmon` 1, 5, 10; `macos-eslogger` exec, exit | Sysmon 1, 10 |
| 3002 | Authentication | `ocsf.Authentication` | 3 Identity & Access Management | `user` | `windows-security` 4624, 4625, 4634; `entra-signin` (three sign-in log kinds) | Security 4624 |
| 4001 | Network Activity | `ocsf.NetworkActivity` | 4 Network Activity | `src_endpoint`, `dst_endpoint` | `sysmon` 3 | Sysmon 3 |
| 4002 | HTTP Activity | `ocsf.HttpActivity` | 4 Network Activity | `http_request` | `web-proxy` request | none |
| 4003 | DNS Activity | `ocsf.DnsActivity` | 4 Network Activity | `query` | `sysmon` 22 | none |
| 4006 | SMB Activity | `ocsf.SmbActivity` | 4 Network Activity | `share` | `windows-security` 5140 | Security 5140 |
| 6003 | API Activity | `ocsf.ApiActivity` | 6 Application Activity | `actor`, `api`, `src_endpoint` | `m365-audit` (non-file operations); `workflow-audit`; `azure-activity` | none |
| 6005 | Datastore Activity | `ocsf.DatastoreActivity` | 6 Application Activity | `actor`, `src_endpoint` | `pgaudit` audit line, permission denied | none |
| 6006 | File Hosting Activity | `ocsf.FileHostingActivity` | 6 Application Activity | `actor`, `file`, `src_endpoint` | `m365-audit` SharePoint and OneDrive file operations | none |
| 201004 | Windows Service Activity | `ocsf.WindowsServiceActivity` | 1 System Activity (Windows extension) | `win_service`, `device` | `windows-security` 7045 | Security 7045 |

Note the term: the OCSF class 1001 is "File System Activity". The schema `$def` and the Rust and
Python types are named `FileActivity`. They are the same thing.

Each class pins `class_uid`, `category_uid` and its `activity_id` enum. The extension class
201004 encodes its extension in the high digits: OCSF computes `class_uid` as
`extension uid × 100000 + category uid × 1000 + class uid`, and the Windows extension uid is 2.

Events carry `severity_id` 1 (Informational) unless the mapping says otherwise. Severity belongs
to detection, not to normalisation.

The original v2 set is six classes (1001, 1007, 3002, 4001, 4006, 201004); the reference scenario
uses five of them (all but 1001). 4002, 4003, 6003, 6005 and 6006 were added additively by plan 0006 step A. The
schema's `$comment` is the changelog.

### 4.6 Findings

| `$def` | OCSF class | Required beyond the base | Notes |
|---|---|---|---|
| `ocsf.DetectionFinding` | 2004 Detection Finding | `finding_info` (with `analytic`, at least one `attacks` entry and at least one `related_events` entry), `confidence_score` (0 to 100), `status_id` | One fingerprint matched one or more events. `severity_id` is a `SentinelSeverityId`. Atomic intel hits carry `osint[]`. |
| `ocsf.IncidentFinding` | 2005 Incident Finding | `finding_info_list` (at least one), `status_id`, `start_time`, `end_time`, `desc` | The incident itself. `desc` is Markdown: the triage reasons. Its members travel in the enclosing bundle. |

A finding's technique, for integrity, is `sub_technique.uid` when present, else `technique.uid`,
for each entry of `finding_info.attacks`.

### 4.7 STIX indicator

`stix.Indicator` is a STIX 2.1 Indicator SDO. Required: `type` (`indicator`), `spec_version`
(`2.1`), `id`, `created`, `modified`, `pattern`, `pattern_type`, `valid_from`, `labels`. The
Sentinel profile adds: a deterministic `id`, exactly one `OriginLabel` in `labels`, and a single
equality comparison in `pattern` when the indicator is used for atomic matching. It is open.
`stix.KillChainPhase` is closed.

### 4.8 Entity

`Entity` is the Sentinel entity registry. Closed. Required: `id`, `udm_version`, `type`, `key`,
`observable_type_id`. Optional: `display_name`, `criticality` (`tier0` to `tier3`, `unknown`),
`attributes` (free object).

`EntityType` is one of `host`, `user`, `process`, `file`, `ip`, `domain`, `url`,
`email_address`, `cloud_resource`, `registry_key`, `service`.

Which entity type an observable names comes from
`schemas/udm/v2/entity-observable-types.json` (ADR 0012), mirrored by `OBSERVABLE_TYPES` in
`crates/sentinel-core/src/udm/entity.rs` and `sentinel_udm.OBSERVABLE_TYPES`; both mirrors' tests
compare their table with the file. OCSF has no domain-specific observable type, and service and cloud
resource both map to Resource UID, so some `type_id`s are shared, and there the observable `name`
decides:

| Entity type | Observable `type_id` | `name` (only where the `type_id` is shared) |
|---|---|---|
| `host` | 1 Hostname | `device.hostname`, `dst_endpoint.hostname` |
| `domain` | 1 Hostname | `query.hostname`, `http_request.url.hostname` |
| `ip` | 2 IP Address | |
| `user` | 4 User Name | |
| `url` | 6 URL String | |
| `file` | 8 Hash | |
| `service` | 10 Resource UID | `win_service.name` |
| `cloud_resource` | 10 Resource UID | `resources[0].uid` |
| `process` | 25 Process | |
| `email_address`, `registry_key` | none yet | |

`entity_type_of_observable(name, type_id)` derives the type: an unshared `type_id` gives its entity
type without reading the name; a shared one gives the type whose `names` list the name; anything else
gives none. The table is descriptive: nothing yet enforces it on `Entity.observable_type_id`.

Resolution (ADR 0012 §4, plan 0006 step C2b): an event observable resolves to an entity when the
entity's `type` is the type derived from the observable's (`name`, `type_id`), its
`observable_type_id` equals the observable's `type_id`, and its `key` equals the observable's
`value`. An observable with no derived type resolves to nothing. So a shared `type_id` cannot
resolve a domain observable to a host entity. Both mirrors expose the match as a resolution key
(`Observable::resolution_key` and `Entity::resolution_key` in Rust; `_event_entities` in
`sentinel_udm.integrity`). Producers of `domain`, `url` and `cloud_resource` observables come after
this change (plan 0006, Rollout; steps C8, C11, C14 and C15).

Entity keys, as the reference generator and the mappings define them: a host is the lower-cased
host name the source vouches for (never a NetBIOS workstation name); a user is
`<domain lower>\<name lower>` or the lower-cased UPN; a process is
`<host fqdn lower>|<process GUID lower, no braces>`; an IP is the address as parsed; a domain is the lower-cased
query or URL host; a URL is the URL lower-cased by `normalise_key` (the source text stays in
`url_string` or `file.uri`); a cloud resource is the lower-cased resource ID, lower-cased by the
mapping, not by `normalise_key` (ADR 0012 §2). An observable's `value` is `normalise_key(type, key)`,
which is the entity key; an empty key gives no observable.

### 4.9 The incident bundle

| `$def` | Purpose | Closed |
|---|---|---|
| `TechniqueStep` | One step of the ordered technique chain: `technique`, optional `tactic`, `first_seen`, `last_seen` (Timestamps), `finding_refs` (at least one). | yes |
| `IncidentBundle` | Everything one piece of malicious activity is made of, closed under reference. | yes |
| `WireIncidentBundle` | An `IncidentBundle` whose incident `severity_id` is 4 or 5. What the connector may publish. | yes |

`IncidentBundle` fields:

| Field | Rule |
|---|---|
| `udm_version`, `id` | `"2"`; an `inc--` ID equal to `incident.metadata.uid`. |
| `origin`, `tlp` | `Origin`; `Tlp`. |
| `title` | Not empty. |
| `triage_reasons` | At least one, none empty (invariant 4). |
| `incident` | `ocsf.IncidentFinding`. |
| `findings`, `events` | At least one each. Events are any `ocsf.Event`, whatever their own severity (invariant 2). |
| `entities`, `indicators` | Arrays, may be empty. |
| `chain` | At least one `TechniqueStep`. |
| `analysis` | Optional array of `AnalysisNote`. |
| `producer` | `Producer`. |

"Closed under reference" means every ID cited inside the bundle resolves to a member of the same
bundle. JSON Schema cannot express that, so integrity checks it in code (section 8).

### 4.10 Analysis notes

| `$def` | Rule |
|---|---|
| `AnalysisNote` | Closed. `id`, `udm_version`, `incident_ref` (the bundle ID), `analyst`, `created_at`, `summary` (1 to 4000 characters), `claims` (at most 50). Optional: `severity_proposal_id`, `technique_proposals`, `hunt_queries` (at most 20). |
| `analyst` | `kind` (`deterministic` or `agent`), `name` and `version` (`SafeToken`), `model` (`ModelId`), required when `kind` is `agent`. |
| `Claim` | Closed. `statement` (1 to 2000), `evidence_refs` (1 to 100 `EvidenceRef`s), `confidence` (0 to 1). |
| `HuntQuery` | Closed. `purpose` (1 to 1000), `language` (`opensearch-dsl`, `ppl`, `sigma`, `ocsf-filter`), `query` (a string up to 8000, or an object with at most 64 properties), optional `expected_technique`. |

Notes may only raise severity (invariant 5). `severity_proposal_id` is a full `SeverityId` in
the schema, so it allows 6. The guardrail caps a proposal at 5. Narrowing the type is in the
backlog (`plans/backlog.md`).

### 4.11 Ground truth: Scenario (restricted)

`Scenario` and `ExpectedIncident` are ground truth for the harness. They are restricted: never an
input to the system under test (invariant 10, ADR 0005).

| `$def` | Rule |
|---|---|
| `Scenario` | Closed. `id`, `udm_version`, `origin` (always `synthetic`), `name` (kebab case), `description`, `kind` (`attack`, `benign`, `mixed`, `adversarial`), `attack_version`, `ocsf_version`, `files`, `expected_incidents`, `benign_refs`. Optional: `author`, `atlas_version`. |
| `files` | Closed. File names for `raw`, `events`, `entities`, `indicators` (NDJSON). At least `raw` or `events`. |
| `ExpectedIncident` | Closed. `label`, `min_severity_id` (4 or 5), `techniques` (at least one), and `event_refs` or `raw_refs` (at least one of them). Optional: `ordered` (default false), `entity_refs`. |
| `benign_refs` | `evt--` or `log--` IDs that must never be a member of a forwarded incident. |

`raw_refs` resolve to events through `metadata.original_event_uid`.

The only labels in git are the committed reference scenarios under
`siem/incoming/synthetic/scenarios/` and `schemas/udm/v2/examples/scenario.json`. Simulator runs
write ground truth only to the restricted volume (`siem/AGENTS.md`, `simulator/AGENTS.md`).

## 5. Open and closed objects

| Kind | Objects | Unknown attributes |
|---|---|---|
| Open (forward compatible) | OCSF events, findings and objects; `stix.Indicator` | Allowed by the schema. Both mirrors keep them and write them back unchanged. Rust stores them in flattened `extra` maps; Python models allow extra fields. |
| Closed | `RawRecord`, `IncidentMessage`, `Producer`, `Entity`, `TechniqueStep`, `Claim`, `HuntQuery`, `AnalysisNote` and its `analyst`, `IncidentBundle`, `ExpectedIncident`, `Scenario` and its `files`, `stix.KillChainPhase` | Rejected by the schema and by both mirrors. |

Openness is not a licence to invent attributes. An unknown attribute must still be a real OCSF
1.10.0 attribute for that class or object, or the drift check fails. A source field with no OCSF
home goes in `unmapped`.

## 6. The mirrors, and what keeps them in step

| Mirror | Location | Contents |
|---|---|---|
| Rust | `crates/sentinel-core/src/udm/` | Types per object group (`cloudevents`, `ocsf`, `events`, `findings`, `stix`, `entity`, `bundle`, `analysis`, `scenario`, `primitives`, `bounded`, `id`), `ids`, `integrity`, `kind` (dispatch). Constants `UDM_VERSION` and `OCSF_VERSION`. |
| Python | `packages/sentinel-udm/src/sentinel_udm/` | `cloudevents`, `ocsf`, `stix`, `model`, `primitives`, `ids`, `integrity`, `bus`, `dispatch`. |

Rust follows "parse, don't validate": an ID with the wrong prefix, a malformed technique ID or a
non-UTC timestamp cannot be constructed, including through deserialisation. Fields not typed this
way are checked by schema validation in `sentinel-eval`.

The tests that catch drift:

| Test | Proves |
|---|---|
| `crates/sentinel-core/tests/udm_contract.rs` | Every example and every reference-scenario line parses into its Rust type, re-serialises to the same JSON value, and the output validates against the schema. Closed objects reject unknown fields; open ones keep them. Schema-invalid mutations of typed fields are rejected. The Rust event classes equal the schema's `ocsf.Event` list, and each has an example. Versions match. |
| `packages/sentinel-udm/tests/test_drift.py` | For every schema object type there is exactly one Python model, and they agree on property names, required set, openness, enums and consts, patterns, length and numeric bounds, and union alternatives. A set of deliberate schema mutations must each be detected. |
| `packages/sentinel-udm/tests/test_roundtrip.py` | Every example and scenario file round-trips losslessly through Python and validates. Unknown OCSF and STIX attributes survive. Closed objects reject `x_unknown`. Unknown envelope types are errors. |
| `packages/sentinel-udm/tests/test_source_classes.py` | The five classes added by plan 0006 step A: schema-invalid edits are refused by the schema and by the Python mirror. |
| `crates/sentinel-core/src/udm/ids.rs` tests, `packages/sentinel-udm/tests/test_ids.py` | Deterministic IDs agree with `scripts/synthetic/udm_ids.py` and with the IDs in the examples. |
| Integrity tests on both sides | One mutation per violation code trips that code (Python asserts the exact `(code, object)` list). |
| `packages/sentinel-udm/tests/test_bus.py` and the `sentinel-bus` tests | Both bus mirrors equal `schemas/bus-topology.v2.json`. |
| `scripts/check_ocsf_profile.py` (gate `ocsf drift`) | The schema and all data use only real OCSF 1.10.0 classes, attributes and enum values. |

Rule from `wire-contract.md`: a change only one side knows about must fail a test. If you add a
schema type and the tests above still pass without a mirror change, add the missing test.

## 7. Deterministic IDs

Every Sentinel ID is `<prefix>--<UUIDv5(NAMESPACE, name)>`. The namespace is one fixed UUID, the
`NAMESPACE` constant, identical in every implementation. Never invent a UUID by hand
(`data.md`).

| Function | UUIDv5 name | Prefix |
|---|---|---|
| `entity_id(type, key)` | `entity:<type>:<normalised key>` | `ent--` |
| `log_id(index, document_id)` | `log:<index>/<document_id>` | `log--` |
| `event_id_from_log(log_id)` | `event:<log id>` | `evt--` |
| `event_id_native(source, native_id)` | `event:<source>/<native id>` (internal events with no raw log) | `evt--` |
| `finding_id(fingerprint_id, version, event_ids)` | `finding:<fingerprint id>@<version>:<event ids sorted, joined by ,>` | `fnd--` |
| `incident_id(seed_finding_id)` | `incident:<seed finding id>` (the finding that opened the incident) | `inc--` |
| `stix_indicator_id(observable_type, value)` | `indicator:<type>:<normalised value>` | `indicator--` |
| `scenario_id(name)` | `scenario:<name>` | `scn--` |
| `analysis_id(incident_id, analyst, seq)` | `analysis:<incident id>:<analyst>:<seq>` | `ana--` |

Key normalisation (`normalise_key`): every key is stripped of surrounding whitespace. Keys of
type `host`, `domain`, `email_address`, `user`, `url` and `file` are also lower-cased. All other
types keep their case. The Rust code is written to match Python's `str.strip()` (including the
four ASCII separators U+001C to U+001F, which Rust's `trim` alone would keep) and `str.lower()`.
The Rust tests pin IDs computed with the Python script for Unicode and whitespace edge cases.

Lineage. A raw record's `id` is `log_id(index, document_id)` where `subject` is
`<index>/<document id>`. An event's `metadata.uid` is `event_id_from_log(metadata.original_event_uid)`.
`sentinel-eval validate` re-derives both.

Implementations:

| Implementation | Role | Parity check |
|---|---|---|
| `scripts/synthetic/udm_ids.py` | Reference. Stdlib only. Used by the reference generator. Also has `trace_id` and `span_id`. | (reference) |
| `sentinel_core::udm::ids` (Rust) | Pipeline and harness. No `trace_id` or `span_id`. | Unit tests pin IDs from the examples and values computed with the script. |
| `sentinel_udm.ids` (Python) | Agents and connector. Also has `trace_id` and `span_id`. | `tests/test_ids.py` loads the script and compares, and checks the examples. |
| `simulator/emitter/ids.py` | The emitter. A subset (`entity_id`, `log_id`, `event_id_from_log`, `scenario_id`, `trace_id`, `span_id`) plus `stable_uuid(*parts)` for source-native IDs (name `native:<parts joined by :>`, a plain UUID with no prefix). | `simulator/tests/test_ids.py` loads the script and compares the namespace, key normalisation and each shared ID (gate `pytest simulator`). |

`trace_id(seed)` is the hex of UUIDv5 `trace:<seed>`; `span_id(seed)` is the first 16 hex digits of
UUIDv5 `span:<seed>`. Synthetic `traceparent` values use them.

## 8. Integrity v2

`check_integrity(bundle)` and `check_wire(bundle)` exist in both languages
(`sentinel_core::udm::integrity`, `sentinel_udm.integrity`). The codes, their semantics and their
order are shared. Never rename a code on one side alone.

A violation is `{code, object, detail}`. `object` is the ID of the offending object. Checks run,
and violations are reported, in the table order below, then in member order within the bundle.
Members are enumerated as events, findings, entities, indicators, analysis notes. Each missing
reference is reported once per citing object.

| # | Code | Violation | `object` |
|---|---|---|---|
| 1 | `duplicate_id` | The same member ID appears twice. | the duplicated ID (once) |
| 2 | `incident_id_mismatch` | `bundle.id` ≠ `incident.metadata.uid`. | the bundle ID |
| 3 | `finding_uid_mismatch` | A finding's `metadata.uid` ≠ its `finding_info.uid`. | the finding ID |
| 4 | `type_uid_mismatch` | An event, finding or the incident has `type_uid` ≠ `class_uid*100 + activity_id`. | that object's `metadata.uid` |
| 5 | `origin_mismatch` | An event, finding, the incident or an indicator carries an origin label other than `origin:<bundle.origin>`. | that object's ID |
| 6 | `incident_finding_mismatch` | The set of `incident.finding_info_list[].uid` ≠ the set of member finding IDs. | the bundle ID |
| 7 | `finding_event_unresolved` | A `finding_info.related_events[].uid` is not a member event. | the finding ID |
| 8 | `finding_intel_unresolved` | An `osint[].uid` is not a carried indicator. | the finding ID |
| 9 | `event_entity_unresolved` | An event observable has no entity whose `type` is the one derived from the observable's (`name`, `type_id`), with the same `observable_type_id` and `key` = `value` (narrowed by plan 0006 step C2b, ADR 0012 §4). | the event ID |
| 10 | `technique_finding_unresolved` | A chain step cites a finding that is not a member. | the step's technique ID |
| 11 | `claim_evidence_unresolved` | An analysis claim cites an ID that is not a member event, entity, finding or indicator. | the note ID |
| 12 | `analysis_incident_mismatch` | A note's `incident_ref` ≠ `bundle.id`. | the note ID |
| 13 | `finding_technique_missing_from_chain` | A finding's technique has no chain step with that technique citing the finding. | the finding ID |
| 14 | `chain_out_of_order` | A step's `first_seen` is strictly earlier than the previous step's (ties are in order). | the step's technique ID |
| 15 | `step_bounds_invalid` | A step has `first_seen > last_seen`. | the step's technique ID |
| 16 | `incident_bounds_invalid` | `incident.start_time > end_time`, or a member event's `time` is outside them. | the bundle ID (inverted bounds) or the event ID |
| 17 | `severity_below_member` | `incident.severity_id` ranks below a member finding's (invariant 5). | the bundle ID, once per offending finding |
| 18 | `empty_triage_reasons` | No triage reason, or only blank ones. | the bundle ID |
| 19 | `severity_not_forwardable` | `check_wire` only: `incident.severity_id` is not 4 or 5. | the bundle ID |

Member IDs: events and findings by `metadata.uid`; entities, indicators and analysis notes by `id`.

`detail` never echoes event content (observable values, labels, command lines). It names
positions, type IDs and member IDs only, because a detail can become a triage reason that reaches
OpenCTI.

Fail open: a bundle with violations is still forwarded at rule severity, with a triage reason
naming each code (invariant 1).

This table is the authoritative one (it was in plan 0002, now archived in `.archive/plans/`). The
Rust module header (`crates/sentinel-core/src/udm/integrity.rs`) pins the `object` semantics:

- `object` for the bundle-level codes `incident_id_mismatch`, `incident_finding_mismatch`,
  `empty_triage_reasons` and `severity_not_forwardable` is the bundle ID. `incident_bounds_invalid`
  reports the bundle ID for inverted bounds and the event ID for an event outside them.
  `severity_below_member` is reported once per offending finding, with the bundle ID as `object`
  and the finding ID in `detail`.
- A finding's technique is `sub_technique.uid` if present, else `technique.uid`, for each entry of
  `finding_info.attacks`.
- Severity order for comparisons: Unknown (0) and Other (99) rank lowest, then 1 to 6.

Cross-language parity is checked by matching the codes and the per-side mutation tests; a single
shared fixture run by both suites is in the backlog (`plans/backlog.md`).

## 9. Time

All canonical time is UTC.

| Field | Form |
|---|---|
| OCSF `time`, `start_time`, `end_time`, `created_time`, `*_time` | `EpochMillis`: integer milliseconds since the Unix epoch. |
| OCSF `time_dt` (datetime profile) | `Timestamp`: RFC 3339, `Z`, 1 to 6 fraction digits or none. |
| CloudEvents `time`, STIX `created` / `modified` / `valid_from`, `TechniqueStep` bounds, `AnalysisNote.created_at` | `Timestamp`. |

The `Timestamp` pattern allows at most 6 fraction digits so both mirrors parse and order
timestamps identically. Rust's `Timestamp` compares instants, not text, so `…:03.5Z` equals
`…:03.500Z`.

Source timestamps are not canonical. Each normaliser converts its source's timestamp with
`sentinel_normalise::source_time(text, naive)` (`crates/sentinel-normalise/src/time.rs`):

| Input | Result |
|---|---|
| Already canonical (`…Z`, ≤ 6 fraction digits) | Returned unchanged, text included. |
| RFC 3339 with an offset | Converted to UTC, millisecond precision. |
| A trailing ` UTC` or ` GMT` zone name | Read as UTC. |
| No zone, and `naive` is `NaiveZone::Utc` | Read as UTC. Use only where the vendor documents UTC (e.g. the Microsoft 365 `CreationTime`). |
| No zone, and `naive` is `NaiveZone::Reject` | `FieldProblem::NoTimeZone`: the record dead-letters as `timestamp has no time zone`. |
| Anything else | `FieldProblem::NotTimestamp`. |

A missing zone is never guessed. The error never carries the input. Today the Winlogbeat-shaped
normalisers (Sysmon and Windows Security) read `@timestamp` with `NaiveZone::Reject`.

`scripts/data/process_dataset.py` applies the same rule to Sentinel-owned timestamps in a dataset
(section 3 of `data-pipeline-and-datasets.md`).

## 10. Invariants that touch data

| Invariant (AGENTS.md) | How the model enforces it |
|---|---|
| 2. Only High and Critical reach OpenCTI; incidents carry all members | `WireIncidentBundle` and `check_wire` (`severity_not_forwardable`). Events in a bundle are any severity. |
| 3. Nothing left behind | Every event keeps `raw_data` (the source record, verbatim) and `unmapped` (every source field not mapped). Bundles are closed under reference (integrity). |
| 4. Every incident explains itself | `triage_reasons` has at least one non-blank entry (`empty_triage_reasons`). Claims cite `EvidenceRef`s that must resolve (`claim_evidence_unresolved`). |
| 5. Severity is monotonic | `severity_below_member`. Analysis notes may only raise. |
| 6. Idempotent everywhere | Deterministic IDs (section 7). Re-delivery of the same record gives the same IDs. |
| 7. Event content is hostile | `raw_data` and string fields are attacker-controlled. Error and integrity text never echo content. |
| 9. Synthetic stays synthetic | `sentinelorigin`, `metadata.labels` and STIX `labels` carry exactly one origin; `origin_mismatch` catches a mixed bundle. |
| 10. Ground truth stays restricted | `Scenario` is never on the bus and never an input to normalisation, detection or analysis. |

## 11. Known differences and open questions

### Rust and Python mirrors

| Difference | Effect |
|---|---|
| Rust keeps several OCSF `*_id` enums as plain integers (`i64`): for example `status_id` on events and findings, `logon_type_id`, `auth_protocol_id`, `share_type_id`, `action_id`, `disposition_id`, `rcode_id`, `confidence_id`, `priority_id`, `impact_id`, `verdict_id`, observable and file `type_id`, `direction_id`, `service_start_type_id`, `service_type_id`, `opcode_id`, `role_id`. Python types most of them as strict `Literal`s. | Rust accepts an out-of-enum value that Python and the schema reject. `sentinel-eval validate` (schema) still catches it in data. Typing `logon_type_id` and `Analytic.uid` in Rust is in the backlog (`plans/backlog.md`). |
| Incident envelope dispatch (section 3). | Both reject; the error differs. |
| Python `jsonschema` lets `$` match before a final newline, so `"1.0\n"` passes Python schema validation of a pattern field. Both typed mirrors reject it. | Affects test-time validation only (backlog). |
| `trace_id` and `span_id` exist only in Python. | None today: only synthetic data derives trace IDs. |

### Simulator and vendor formats

The simulator's records differ from the vendors' in documented ways. Each source's input
contract states its own differences in its `description` (`data-model/v1/sources/*.schema.json`).
For example, the Microsoft 365 contract notes that the simulator writes `CreationTime` with
milliseconds while the API writes whole seconds, both without a zone and both UTC.

Open questions recorded in `data-model/v1/README.md` ("Open questions"):

- Windows 7045 has no actor, and OCSF 1.10.0 marks `actor` required for Windows Service Activity.
- `src_endpoint` is required in API, Datastore and File Hosting Activity, but the source IP may be
  absent or invalid.
- No observable type yet for `domain`, `url` and `cloud_resource` entities.
- The simulator's `subject` is a host, UPN or database host, not `<index>/<document id>`.
- Lineage check on vectors: because of the `subject` difference, a simulator-shaped raw record
  (and every `data-model/v1/vectors/` input) fails the lineage check in `sentinel-eval validate`
  ("subject is not <index>/<document id>"). No gate runs `sentinel-eval validate` on the vectors,
  so nothing fails yet. Decide this before the emitter publishes.

## 12. How to change the model safely

Use the `/contract-change` skill. It walks the same steps. In short:

1. **Classify the change first, and write the decision down.**

   | Change | Version |
   |---|---|
   | New optional field, new class, new optional object | Additive: same `udm_version` ("2"). Add a line to the schema `$comment` changelog. |
   | Tightening (a smaller enum, a stricter pattern, a length or range bound; same meaning), when every producer in this repository already satisfies it **and** no consumer outside this repository reads the version | Same `udm_version`. Add a changelog entry with the date, what was narrowed, the evidence that every in-repository producer conforms, and the rollout order: consumers first (every in-repository reader: `sentinel-core` users such as `sentinel-pipeline` and `sentinel-eval`, then `sentinel-udm` users), then producers. ADR 0003, amendment of 2026-12-04. |
   | Rename, removal, type change, new required field, changed meaning, OCSF version bump, or a tightening that fails either condition | New `schemas/udm/v<N+1>/` beside v2. Consumers read both until the producer has rolled out. |

2. **Schema first.** Edit `schemas/udm/v2/udm.schema.json`. Prefer an existing OCSF or STIX
   attribute. Never redefine an OCSF or STIX field. Sentinel-specific fields go only in
   Sentinel-owned objects or OCSF's extension points (`metadata.labels`, `unmapped`, observables).
   If an OCSF-backed `$def` is new, add it to `CLASS_DEFS` or `OBJECT_DEFS` in
   `scripts/check_ocsf_profile.py`, or the drift check will not see it.
3. **Rust mirror.** `crates/sentinel-core/src/udm/`: the type, `ids` if identity changes,
   `integrity` if a reference changes. A new event class also goes into `OcsfEvent`.
4. **Python mirror.** `packages/sentinel-udm/src/sentinel_udm/`: the model, and its entry in
   `MIRRORS` in `tests/test_drift.py`. A new event class also goes into `ocsf.EVENT_CLASSES`.
5. **Integrity.** A new cross-reference gets a new code in the section 8 table, an
   implementation, and a mutation test, on both sides.
6. **Examples and generator.** Every type has a valid example in `schemas/udm/v2/examples/`. The
   examples are generated: edit `scripts/synthetic/reference_scenario.py` or
   `scripts/synthetic/class_examples.py`, then re-run `scripts/synthetic/reference_scenario.py`
   (it writes every example; `class_examples.py` has no entry point). Add the new file to the example lists in
   `crates/sentinel-core/tests/udm_contract.rs` and `packages/sentinel-udm/tests/test_roundtrip.py`.
   If normalisation changes, `crates/sentinel-normalise` changes with it.
7. **Normalisation layer.** If a mapping targets the new attribute, update the mapping in
   `data-model/v1/mappings/` and run `check_mappings.py`.
8. **One commit.** All of the above together.
9. **Gates.** `scripts/verify.sh` (all scopes). The gates that prove a model change are
   `cargo test`, `pytest udm`, `mypy sentinel-udm`, `udm validate`, `ocsf drift`,
   `harness golden` and `synthetic repro` (see `verification.md`). Then a `contract-guardian`
   review.

A topology change (`schemas/bus-topology.v2.json`) also needs a migration plan, because
quorum-queue arguments cannot change in place.
