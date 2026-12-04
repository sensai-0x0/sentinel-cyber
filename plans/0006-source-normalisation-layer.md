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

## Status
- **Built:** step A (schema, Rust core, examples), A2 (Python mirror), B part 1 (source contracts,
  mappings, raw vectors, `check_vectors.py`, `check_mappings.py`), D0 (dataset check and report),
  and `source_time` (UTC conversion) used by the Windows normalisers.
- **Not started:** B part 2 (expected OCSF for each event vector), C (normalisers for the seven new
  sources and the `delta` changes), D (the `data-model` gate), reviews.
- **Notes for step C:**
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
