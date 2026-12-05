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
- `config/v1/`: the flag registry (ADR 0015, plan 0008). `flags.json` lists every environment
  variable and flag a service may read, shaped by `flags.schema.json` (`registry_version` const;
  its `$comment` holds the changelog and bump rules: a new flag is additive; a new `test`/`prod` rule
  follows the tightening rule above; a rename, removal or loosening is `config/v2`). `vectors.json`
  (shaped by `vectors.schema.json`) is the parity suite `crates/sentinel-config` and
  `packages/sentinel-config` must both pass. `docs/reference/flags.md` is generated from it.
- `log/v1/log-record.schema.json`: the one log line every service writes (`shared/log-normalizer`).
- `threats/known-threats.v1.json`: the known-threat catalogue, shaped by `known-threats.v1.schema.json`
  (closed; no stub may set a Critical floor). `scripts/check_ocsf_profile.py` checks its OCSF ids. The Rust enum
  `sentinel_fingerprint::KnownThreat` and the Python enum `sentinel_udm.threats.KnownThreat` are
  tested against it entry by entry; change all three together. Check every ATT&CK id with
  `/attack-lookup` and every OCSF class and activity against the pinned OCSF 1.10.0.
