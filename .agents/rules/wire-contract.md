---
paths:
  - "schemas/**"
  - "crates/sentinel-core/src/udm/**"
  - "crates/sentinel-core/tests/**"
  - "crates/sentinel-bus/**"
  - "crates/sentinel-normalise/**"
  - "packages/sentinel-udm/**"
---

# Canonical model and wire contract rules (ADR 0003, ADR 0006)

`schemas/udm/v2/udm.schema.json` is the **source of truth** for every object Sentinel handles. It
profiles industry standards: OCSF 1.10.0 (events, findings), STIX 2.1 (intel), CloudEvents 1.0
(bus envelopes), ATT&CK v20.1, W3C Trace Context. Two mirrors conform to it:

1. Rust: `crates/sentinel-core/src/udm/` (types, `ids`, `integrity`)
2. Python: `packages/sentinel-udm` (`sentinel_udm`: models, `ids`, `integrity`, `bus`, `cloudevents`)

Both test suites parse every file in `schemas/udm/v2/examples/` and the reference scenario,
re-serialise them losslessly, and validate the result against the schema. The bus payloads are
`RawRecord` (`sentinel.raw`) and `IncidentMessage` (`sentinel.incidents`, `sentinel.analysed`);
the connector publishes only `WireIncidentBundle`s. The RabbitMQ topology follows the same pattern:
`schemas/bus-topology.v2.json`, `crates/sentinel-bus`, `sentinel_udm.bus`.

## Using the standards
- Use the standard's field names and enums. `scripts/check_ocsf_profile.py` checks the schema and
  all data against the pinned OCSF definitions (`scripts/fetch-ocsf.sh`).
- Sentinel adds only what the standards lack, and only in Sentinel-owned objects (the bundle,
  entity, chain, analysis note, scenario) or OCSF's own extension points (`metadata.labels`,
  `unmapped`, observables). Never redefine an OCSF or STIX field.
- OCSF and STIX objects are open (forward compatible): mirrors keep unknown attributes. Sentinel-owned
  objects are closed: both sides reject unknown fields.

## Changing the model
- Schema first, then both mirrors, examples and the reference generator, **in one commit**.
- Additive optional field → same `udm_version`.
- A tightening (an existing field accepts a strict subset of what it did, with the same meaning: a
  smaller enum, a stricter pattern, a length or range bound) → same schema version only if **both**
  hold: every producer in this repository already satisfies it, and no consumer outside this
  repository reads that version. Record it in the schema `$comment` changelog: the date, what was
  narrowed, the evidence that every in-repository producer conforms, and the rollout order
  (consumers first: every in-repository reader, that is `sentinel-core` users such as
  `sentinel-pipeline` and `sentinel-eval`, then `sentinel-udm` users; then producers). ADR 0003,
  amendment of 2026-12-04. The same rule applies to every versioned schema here (`udm_version`,
  `log_version`), with the entry in that schema's own `$comment`.
- Anything else (rename, remove, type change, new required field, semantics change, OCSF version
  bump, or a tightening that fails either condition) → new `schemas/udm/v<N+1>/` beside the old
  one, and consumers read both until the producer has rolled out.
- A change only one side knows about must fail tests.
- Integrity rules and violation codes are identical in both languages (the table in `docs/developer/data-model.md` §8). A new rule
  gets a new code in the table, an implementation and a mutation test **on both sides**.
- Quorum-queue arguments can't change in place, so a topology change needs a migration plan.
