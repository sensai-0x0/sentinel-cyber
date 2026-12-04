# AGENTS.md: schemas/ (canonical data model)

Source of truth for every object Sentinel handles, built on industry standards (ADR 0003, plan
0002): OCSF 1.10.0 for events and findings, STIX 2.1 for intel, CloudEvents 1.0 for bus
envelopes, ATT&CK v20.1, JSON Schema 2020-12.

## Rules
`.agents/rules/wire-contract.md` and `data.md`.
- Schema first; then the Rust mirror (`crates/sentinel-core`), the Python mirror
  (`packages/sentinel-udm`), examples and generators, in the same commit.
- Use the standard's own field names and enums. Add Sentinel-specific fields only where the
  standard has no place for them, and only in the Sentinel envelope or bundle, never by
  redefining an OCSF or STIX field.
- Non-additive change → new version directory; the consumer reads both during rollout. Exception:
  a tightening that every in-repository producer already satisfies, of a version no outside
  consumer reads, stays in place with a changelog entry (`.agents/rules/wire-contract.md`).
- Every type has a valid example under `examples/`, and both language test suites round-trip it.

## Other catalogues here
- `log/v1/log-record.schema.json`: the one log line every service writes (`shared/log-normalizer`).
- `threats/known-threats.v1.json`: the known-threat catalogue, shaped by `known-threats.v1.schema.json`
  (closed; no stub may set a Critical floor). `scripts/check_ocsf_profile.py` checks its OCSF ids. The Rust enum
  `sentinel_fingerprint::KnownThreat` and the Python enum `sentinel_udm.threats.KnownThreat` are
  tested against it entry by entry; change all three together. Check every ATT&CK id with
  `/attack-lookup` and every OCSF class and activity against the pinned OCSF 1.10.0.
