# Plan 0001: Unified data model and deterministic test harness

- Status: **In progress**
- Owner: architect (design), rust-pipeline-engineer, opencti-integrator (build),
  contract-guardian, security-reviewer (review)
- Decisions: ADR 0003 (unified data model), ADR 0004 (analysis layer)

## Goal
One data model for everything Sentinel touches, from raw SIEM log to OpenCTI-bound incident,
and a deterministic harness that proves, on synthetic data, two things:
1. **Detection quality**: precision/recall per severity and technique.
2. **Completeness ("nothing left behind")**: when activity is flagged as malicious, every event,
   entity, technique and intel hit that makes up that activity travels downstream together.

## Scope
In:
- `schemas/udm/v1/udm.schema.json`: LogEvent, Event, Entity, Finding, Incident, Indicator,
  AnalysisNote, Scenario (ground truth). Examples for each.
- Directory layout: `siem/`, `threat-intel/`, `analysis/` with `config/`, `incoming/`, `processed/`.
- A complete synthetic scenario as a reference for hand-made data.
- Rust: UDM types in `sentinel-core`, the integrity checker, and a new `sentinel-eval` crate
  (`validate`, `score`).
- Python: Pydantic mirror of the UDM, the same integrity checker, and an origin policy
  (synthetic data never reaches a production OpenCTI).
- Wire payload changes from `TriagedAlert` to UDM `Incident` (pre-release; no deployed consumers).
- Hooks: validate data files on write.

Out (next plans): normalisers, triage scoring, fingerprint engine, correlation, the agentic
analysis runtime, the STIX mapper, the local stack.

## Design summary

### Data flow and model
```
siem/incoming          analysis (deterministic → agentic)                threat-intel
LogEvent ─normalise─► Event ─fingerprint─► Finding ─correlate─► Incident ─analyse─► Incident+AnalysisNotes ─► OpenCTI
                        │                                          ▲                                   │
                        └── Entity (deterministic IDs) ────────────┘          Indicator ◄─ feedback ◄──┘
```

### IDs
`<prefix>--<uuid>`; prefixes `log evt ent fnd inc ana ind scn`. UUIDv5 under the Sentinel
namespace `3319c3fd-aef2-48eb-aabd-2815186ad8d4`, so IDs are reproducible from content:

| Object | UUIDv5 name |
|---|---|
| Entity | `entity:<type>:<normalised key>` |
| LogEvent | `log:<source.index>/<source.document_id>` |
| Event | `event:<log id>` (or `event:<source>/<native id>` for internal events with no log) |
| Finding | `finding:<fingerprint id>@<version>:<sorted event ids joined by ,>` |
| Incident | `incident:<seed finding id>` (the first finding that opened it) |

### Completeness invariant (checked in code, not just in prose)
An Incident is *closed under reference*:
- every `finding.event_refs` ∈ `incident.events`
- every `event.entities[].ref` ∈ `incident.entities`
- every `technique.finding_refs` ∈ `incident.findings`
- every `finding.intel_refs` ∈ `incident.indicators`
- every `analysis.claims[].evidence_refs` resolves inside the incident
- every technique in any finding appears in `incident.techniques`; the chain is ordered by `first_seen`
- member events keep their **own** severity, so low-severity steps of a high-severity chain are
  carried, not filtered
- no duplicate IDs; `first_seen`/`last_seen` bound all member events

Violation codes are shared by both languages and appear in harness reports:

| Code | Meaning |
|---|---|
| `duplicate_id` | the same ID appears twice among events, entities, findings, indicators or analysis notes |
| `finding_event_unresolved` | a finding cites an event that is not a member |
| `finding_intel_unresolved` | a finding cites an indicator that is not carried |
| `event_entity_unresolved` | an event links an entity that is not carried |
| `technique_finding_unresolved` | a chain step cites a finding that is not a member |
| `claim_evidence_unresolved` | an analysis claim cites something not in the incident |
| `analysis_incident_mismatch` | an analysis note's `incident_ref` is not this incident |
| `finding_technique_missing_from_chain` | a finding's technique has no chain step |
| `chain_out_of_order` | chain steps are not sorted by `first_seen` |
| `step_bounds_invalid` | a step has `first_seen > last_seen` |
| `incident_bounds_invalid` | `first_seen > last_seen`, or a member event lies outside the incident's bounds |
| `empty_triage_reasons` | no triage reasons |
| `severity_not_forwardable` | wire check only: severity below high |

Both languages implement `check_integrity(incident) -> [violations]` and `check_wire(incident)`
(integrity plus `severity_not_forwardable`). It runs in the harness,
before publish (Rust), and on consume (Python). Under the fail-open posture, a violating incident is
still forwarded, with a `triage_reasons` entry naming the violation.

### Harness (`sentinel-eval`)
- `validate <path>`: schema-validates any `.json`/`.ndjson` (type inferred from the ID prefix),
  and checks referential integrity across a scenario directory.
- `score --scenarios <dir> --predictions <incidents.ndjson> [--baseline report.json] [--json]`:
  matches expected incidents to predicted ones and reports:
  - recall per expected severity, precision per predicted severity, F1
  - recall per technique
  - **completeness**: event, entity and technique coverage per matched incident, plus chain order
  - benign leakage: benign events found inside forwarded incidents
  - integrity violations across all predicted incidents
  - gates: Critical recall = 1.0; completeness = 1.0; zero integrity violations; High precision ≥ baseline
- It does **not** contain a detector. Until the pipeline exists, predictions come from a file.
  It never fabricates detections.

## Work breakdown
| # | Owner | Deliverable | Proving test |
|---|---|---|---|
| 1 | architect (lead) | Plan, ADR 0003/0004, schema, examples, sample scenario, directories | `sentinel-eval validate` passes on all of them |
| 2 | rust-pipeline-engineer | `sentinel-core::udm` types + `integrity`; retire `TriagedAlert`; `sentinel-bus` header | Rust types round-trip every example and their output validates against the schema; integrity unit tests for each violation |
| 3 | rust-pipeline-engineer | `crates/sentinel-eval` (validate, score, gates) | Scoring tests with hand-built predictions: perfect, missed critical, incomplete incident, benign leakage, wrong order |
| 4 | opencti-integrator | `sentinel_cti.udm` Pydantic mirror + `integrity` + origin policy; retire `TriagedAlert` | Same examples parse and validate; integrity parity tests |
| 5 | lead | Hooks: validate data on write; `verify.sh` data gate | Hook blocks an invalid file in a manual test |
| 6 | contract-guardian, security-reviewer | Review | APPROVE |

## Gates
`scripts/verify.sh` green, including the new data-validation gate; reviewers approve.
