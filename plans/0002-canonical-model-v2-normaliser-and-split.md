# Plan 0002: Canonical model v2 (standards), Rust normaliser, Python split, runtime topology

- Status: **In progress**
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
| Sysmon 10 | Process Activity 1007 / Open 3 | `actor.process` = source, `process` = target, `requested_permissions` = GrantedAccess |
| Security 4624 | Authentication 3002 / Logon 1 | `logon_type_id`, `auth_protocol_id`, `user`, `src_endpoint`, `dst_endpoint`, `is_remote` |
| Security 5140 | SMB Activity 4006 / File Open 2 | `share`, `share_type_id` = 1, `actor.user`, `src_endpoint` |
| System 7045 | Windows Service Activity 201004 / Create 1 | `win_service` (name, cmd_line, start/type ids) |

## Gates
`scripts/verify.sh` green (rust, python, data incl. OCSF drift); reviewers approve.
