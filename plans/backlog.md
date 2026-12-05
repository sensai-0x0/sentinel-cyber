# Backlog: open follow-ups from archived plans

Plans whose work is done move to `.archive/plans/` (see `.archive/README.md`). Their open
follow-ups move here, so nothing is lost. Each item keeps its origin. Check an item against
develop before starting it: some may have been fixed since they were written. When an item lands,
delete it here and record it in the working log.

## From plan 0002 (canonical model v2), archived 2026-12-05

| Item | Area | Note |
|---|---|---|
| Rust keeps several OCSF `*_id` enums as plain integers (`logon_type_id`, `status_id`, `action_id`, `disposition_id`, `rcode_id`, `opcode_id`, `role_id`, `type_id`, `category_ids`). The schema and Python reject values outside the enum. | `crates/sentinel-core` | Plan 0006 decision 1: the vector gate (C4) comes first; closed types are deferred (A6). |
| JSON Schema accepts integral floats (`2.0`) for integer fields and enums. Both mirrors reject them, and `sentinel-eval validate` reports the drift. | schema | Only a third-party producer could hit it. |
| Invariant 3: fields outside `winlog.event_data` (for example `winlog.provider_name`, `host.*`) survive only in `raw_data`, not in `unmapped`. | normalisation | Plan 0006 decision 9 and the unmapped rule cover the new sources. |
| An oversize High or Critical bundle is dead-lettered by the connector. Once the STIX mapper exists, publish a minimal stub incident (ID, severity, title, reason) instead. | `threat-intel/connector` | Security review M4. |
| One shared integrity fixture (mutation → expected `[{code, object, detail}]`) run by both suites, so parity is tested, not checked by inspection. | both mirrors | Contract review N8. |
| Before a model provider is wired: decoding before a model sees content, per-call model telemetry, and per-entity, per-source and global budgets. | `analysis/` | `ai-security.md`; see `docs/design/model-gateway.md`. |
| Schema tightening: `severity_proposal_id` → `SentinelSeverityId` (the guardrail already caps at 5); type `logon_type_id` and `Analytic.uid` in Rust; `technique_proposals` maxItems; a depth and size bound on the object form of `HuntQuery.query` (today only the 4 MiB runner budget bounds it). | schema, both mirrors | A `/contract-change`. The RawRecord `type` segment is done (contract F5). |
| Python `jsonschema` matches `$` before a final newline, so `"1.0\n"` passes Python schema validation of a pattern field. Both typed mirrors reject it. | test tooling | Affects test-time validation only. |
| `.env.example` configures plain AMQP. With TLS required by default, local stacks need TLS on RabbitMQ or `SENTINEL_DEV_INSECURE_TLS=true`. | local stack | Agents may not edit `.env*` files; a human change. |
| `sanitise_text` is a denylist with known bypasses: reference-style images and links, link text with line breaks or nested brackets, protocol-relative `//host` URLs, URLs after `_`. Escape markdown metacharacters after stripping, cover `//host`, add the six probes as tests, and apply it again in the STIX mapper. | `analysis/agents` | Before any model provider is wired. |
| Envelope dispatch: Rust treats any `…sentinel.incident.*` type as an `IncidentMessage` (then fails validation); Python accepts only the two exact incident types. Align Rust to the exact types. | `crates/sentinel-core` | Both reject today; only the error differs. |
| Criterion benchmarks for `sentinel-normalise`. | `crates/` | `performance.md`; plan 0007 places them in `benches/`. |
| Producers that publish with headers and publisher confirms on the v2 stages. | bus | The simulator publisher is built; the others are plan 0007 P6b and later. |
| Rust parity anchor: a `sentinel-core` test that reads `docs/developer/data-model.md` §8 (for example with `include_str!`) and checks `ViolationCode::ALL` against it, as the Python test does. Today the Rust test checks a list written into the test. | `crates/sentinel-core` | Contract review of the archive move, 2026-12-05; not a regression. |

## Dependency advisories (`cargo audit`, 2026-12-05)

| Item | Area | Note |
|---|---|---|
| Replace `chrono` (RUSTSEC-2026-0543, unmaintained; no known vulnerability). It is a direct dependency of `sentinel-core` and a dev-dependency of `sentinel-log` and `sentinel-normalise`. Candidates: `time` (already in the tree, now 0.3.55) or `jiff`. Timestamps cross the wire contract, so the change needs RFC 3339 round-trip tests against the existing examples. | `crates/` | Found in the plan 0008 C3 audit. The `time` vulnerability (RUSTSEC-2026-0009) was fixed by bumping `time` to 0.3.55 on 2026-12-05. |

