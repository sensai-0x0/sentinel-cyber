# Plan 0002: Canonical model v2 (standards), Rust normaliser, Python split, runtime topology

- Status: **Done** (pending review); known gaps below
- Decisions: ADR 0005 (topology), ADR 0006 (canonical model on standards)
- Depends on: plan 0001 (harness v1), which is checkpointed on develop first

## Goal
1. `schemas/udm/v2/`: the canonical model on OCSF 1.10.0 + STIX 2.1 + CloudEvents 1.0, with examples.
2. `crates/sentinel-normalise`: idiomatic Rust normalisers from source-native records to OCSF,
   digesting the canonical model through one trait interface.
3. Python split into a uv workspace: the shared model (`packages/sentinel-udm`), the **agent network**
   (`analysis/agents`, `sentinel-analysis`), and the OpenCTI connector (`threat-intel/connector`,
   `sentinel-cti`), separate from the Rust high-performance read path.
4. Bus topology v2: three stage exchanges (`sentinel.raw`, `sentinel.incidents`, `sentinel.analysed`).
5. Harness on v2; UDM v1 removed.

## Work breakdown
| # | Owner | Deliverable | Proving test |
|---|---|---|---|
| 1 | lead | ADR 0006, `schemas/udm/v2/udm.schema.json`, `bus-topology.v2.json`, v2 reference generator + examples | All examples validate (Python jsonschema); drift check vs OCSF 1.10.0 |
| 2 | lead | `scripts/fetch-ocsf.sh`, `scripts/check_ocsf_profile.py` (drift) | Profile uses only real OCSF classes/attributes/enums |
| 3 | rust-pipeline-engineer | `sentinel-core::udm` v2 types (OCSF profile structs, bundle, STIX indicator, CloudEvent), ids, integrity v2 | Round-trip + schema validation of every v2 example; one mutation test per code |
| 4 | rust-pipeline-engineer | `sentinel-normalise`: `Normaliser` trait, `Registry`, `sysmon` (1, 3, 10) and `windows-security` (4624, 5140, 7045) normalisers | Normalising the reference raw records reproduces the reference OCSF events exactly; unknown event IDs dead-letter with a reason; unmapped fields preserved |
| 5 | rust-pipeline-engineer | `sentinel-eval` on v2; `sentinel-bus` topology v2 | Golden incident passes all gates; mutations fail the right gates |
| 6 | opencti-integrator | uv workspace; `packages/sentinel-udm` (v2 models, ids, integrity); `threat-intel/connector` (admission on v2); `analysis/agents` skeleton (guardrails: citation check, raise-only, no-ground-truth import test) | Parity tests with Rust codes; drift tests vs schema |
| 7 | lead | Remove UDM v1; update verify.sh, hooks, rules, skills, docs | `scripts/verify.sh` green |
| 8 | contract-guardian, security-reviewer | Review | APPROVE |

## Mapping of the reference scenario (raw → OCSF)
| Raw | OCSF class / activity | Notes |
|---|---|---|
| Sysmon 1 | Process Activity 1007 / Launch 1 | `process`, `process.parent_process`, `actor.user`, `device` |
| Sysmon 3 | Network Activity 4001 / Open 1 | `src_endpoint`, `dst_endpoint`, `connection_info.direction_id` = 2 (Outbound), `actor.process` |
| Sysmon 10 | Process Activity 1007 / Open 3 | `actor.process` = source, `process` = target, `actual_permissions` = GrantedAccess (the granted mask, as an integer) |
| Security 4624 | Authentication 3002 / Logon 1 | `logon_type_id`, `auth_protocol_id`, `user`, `src_endpoint`, `dst_endpoint`, `is_remote` |
| Security 5140 | SMB Activity 4006 / Other 99, `activity_name` "Share Access" | `share`, `share_type_id` = 1, `actor.user`, `src_endpoint`. OCSF 1.10.0 SMB activities are file operations only (1–6), so a share connect is Other rather than a misleading File Open |
| System 7045 | Windows Service Activity 201004 / Create 1 | `win_service` (name, cmd_line, start/type ids) |

## Known gaps (follow-ups, not blockers)
- OCSF `*_id` enums kept as plain integers in Rust (`logon_type_id`, and since plan 0006 step A
  `status_id`, `action_id`, `disposition_id`, `rcode_id`, `opcode_id`, `role_id`, `type_id`,
  `category_ids`); the schema and Python reject values outside the enum. Plan 0006 makes closing
  this, or the vector gate, a precondition of step C.
- JSON Schema accepts integral floats (`2.0`) for integer fields and enums; both mirrors reject
  them, and `sentinel-eval validate` reports the drift. Only a third-party producer could hit it.
- Invariant 3: fields outside `winlog.event_data` (e.g. `winlog.provider_name`, `host.*`) survive only in
  `raw_data`, not in `unmapped`. Decide whether `unmapped` should carry them.
- Resolved in review: 4624 `IpAddress`/`IpPort` of `-` means absent; digit-string process IDs are accepted;
  lookup fallbacks to 99 keep the source value in `unmapped`; invalid IPs and hashes stay in `unmapped`
  and make no entity; records over 4 MiB dead-letter as `oversized`.
- Resolved in review: the schema now types `metadata.uid` per class and `original_event_uid` as a LogId,
  and `SourceType` uses the RawRecord `type` alphabet.
- An oversize High/Critical bundle is dead-lettered by the connector. Once the STIX mapper exists, it
  should publish a minimal stub incident (ID, severity, title, reason) instead (security review M4).
- One shared integrity fixture (mutation → expected `[{code, object, detail}]`) run by both suites, so
  parity is tested rather than checked by inspection (contract review N8).
- Not built yet, required by `ai-security.md` before a model provider is wired: decoding before a model
  sees content, per-call model telemetry, and per-entity, per-source and global budgets.
- Schema tightening, next contract change: the RawRecord `type` segment (done: contract F5, 2026-12-04); `severity_proposal_id` → `SentinelSeverityId` (the guardrail already caps at 5);
  type `logon_type_id` and `Analytic.uid` in Rust; `technique_proposals` maxItems; a depth and size bound on the object form of
  `HuntQuery.query` (today only the 4 MiB runner budget bounds it). Python `jsonschema` matches `$` before
  a final newline, so `"1.0\n"` passes Python schema validation of a pattern field; both typed mirrors
  reject it, so this affects test-time validation only.
- `.env.example` still configures plain AMQP. With TLS now required by default, local stacks need either
  TLS on RabbitMQ or `SENTINEL_DEV_INSECURE_TLS=true` (the file is outside what agents may edit).
- `sanitise_text` is a denylist with known bypasses (security re-review): reference-style images and
  links, link text with line breaks or nested brackets, protocol-relative `//host` URLs, URLs after `_`.
  Fix before any model provider is wired: escape markdown metacharacters after stripping, cover `//host`,
  add the six probes as tests, and apply it again in the STIX mapper.
- Envelope dispatch: Rust treats any `…sentinel.incident.*` type as an IncidentMessage (then fails
  validation); Python accepts only the two exact incident types. Both error; align Rust to exact types.
- Hot-path follow-up (`performance.md`): criterion benches for `sentinel-normalise`.
- Producers that publish with headers and publisher confirms on the v2 stages are not built; the bus
  crate declares the topology only.

## Gates
`scripts/verify.sh` green (rust, python, data incl. OCSF drift); reviewers approve.

## Normalisation conventions (pinned by the reference generator)
`scripts/synthetic/reference_scenario.py` is the executable specification: its mapping
functions produce `events.ndjson`, and `sentinel-normalise` must reproduce that file exactly from
`raw.ndjson`.
- `raw_data` = compact JSON of the CloudEvent `data`, source key order preserved.
- `unmapped` = every `winlog.event_data.*` field the mapping did not consume, keyed by dotted
  source path, plus `winlog.channel` and `winlog.record_id`. Nothing is discarded.
- `time` = `@timestamp` in epoch ms; `time_dt` = `@timestamp`; events are `severity_id` 1
  (severity belongs to findings, not to raw activity).
- `device.type_id` = 0 (Unknown): the type is enrichment from the inventory, not in the record.
- Observables carry the normalised entity key as `value`. Process key =
  `<host fqdn lower>|<ProcessGuid lower, no braces>`; user key = `<domain lower>\\<name lower>`.
- Lineage is checked by `sentinel-eval validate`: a RawRecord `id` = `log_id(subject)`, and an event's
  `metadata.uid` = `event_id_from_log(metadata.original_event_uid)`.
- `@timestamp` must be RFC 3339 UTC (`Z`). Duplicate JSON keys: the last value wins (both languages).
- A 4624 `WorkstationName` is a NetBIOS name, so it maps to `src_endpoint.hostname` but is not
  resolved to a host entity (no inventory lookup in the normaliser); the source IP is.

## Integrity v2 (both languages, identical codes and semantics)
`check_integrity(bundle) -> [violation]` and `check_wire(bundle)` (adds `severity_not_forwardable`).
A violation is `{code, object, detail}`; `object` is the ID of the offending object (the bundle ID
for bundle-level codes). Each missing reference is reported once per citing object. Order of checks
and of reported violations: the table order, then member order within the bundle.

"Member IDs": events by `metadata.uid`, findings by `metadata.uid`, entities by `id`, indicators by
`id`, analysis notes by `id`. A finding's technique = `sub_technique.uid` if present, else
`technique.uid`, for each entry of `finding_info.attacks`.

| Code | Violation | Carried from v1 |
|---|---|---|
| `duplicate_id` | the same member ID appears twice | yes |
| `incident_id_mismatch` | `bundle.id` ≠ `incident.metadata.uid` | new |
| `finding_uid_mismatch` | a finding's `metadata.uid` ≠ its `finding_info.uid` | new |
| `type_uid_mismatch` | an event, finding or the incident has `type_uid` ≠ `class_uid*100 + activity_id` | new |
| `origin_mismatch` | an event, finding, the incident or an indicator carries an origin label other than `origin:<bundle.origin>` | new |
| `incident_finding_mismatch` | the set of `incident.finding_info_list[].uid` ≠ the set of member finding IDs | new |
| `finding_event_unresolved` | `finding_info.related_events[].uid` is not a member event | yes |
| `finding_intel_unresolved` | `osint[].uid` is not a carried indicator | yes |
| `event_entity_unresolved` | an event observable has no entity of the type derived from its (`name`, `type_id`) with the same `observable_type_id` and `key` = `value` (narrowed 2026-12-04, plan 0006 step C2b, ADR 0012 §4) | yes (now via observables) |
| `technique_finding_unresolved` | a chain step cites a finding that is not a member | yes |
| `claim_evidence_unresolved` | an analysis claim cites an ID that is not a member event, entity, finding or indicator | yes |
| `analysis_incident_mismatch` | an analysis note's `incident_ref` ≠ `bundle.id` | yes |
| `finding_technique_missing_from_chain` | a finding's technique has no chain step with that technique citing the finding | yes |
| `chain_out_of_order` | a step's `first_seen` is strictly earlier than the previous step's (ties are in order) | yes |
| `step_bounds_invalid` | a step has `first_seen > last_seen` | yes |
| `incident_bounds_invalid` | `incident.start_time > end_time`, or a member event's `time` lies outside them | yes |
| `severity_below_member` | `incident.severity_id` is lower than a member finding's `severity_id` (invariant 5) | new |
| `empty_triage_reasons` | no triage reason, or only blank ones | yes |
| `severity_not_forwardable` | wire check only: `incident.severity_id` not in {4, 5} | yes |

A bundle with violations is still forwarded at rule severity, with a `triage_reasons` entry naming
each code (fail open for visibility, invariant 1).

Pinned semantics (agreed between the Rust and Python implementations):
- `object` for the bundle-level codes `incident_id_mismatch`, `incident_finding_mismatch`,
  `empty_triage_reasons` and `severity_not_forwardable` is the bundle ID. `incident_bounds_invalid`
  reports the bundle ID for inverted bounds and the event ID for an event outside them.
  `severity_below_member` is reported once per offending finding, with the bundle ID as `object` and
  the finding ID in `detail`.
- Severity order for comparisons: Unknown (0) and Other (99) rank lowest, then 1 to 6.
- `detail` never echoes event content (observable values, labels, command lines). It names positions,
  type IDs and member IDs only, because details can become triage reasons that reach OpenCTI.
- An analysis note may raise severity to Critical (5) at most. A Fatal (6) proposal is capped at 5,
  because 6 is not forwardable.
