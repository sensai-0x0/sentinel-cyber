---
paths:
  - "schemas/**"
  - "crates/sentinel-core/src/udm/**"
  - "crates/sentinel-core/tests/**"
  - "crates/sentinel-bus/**"
  - "python/src/sentinel_cti/udm.py"
  - "python/src/sentinel_cti/integrity.py"
  - "python/src/sentinel_cti/bus.py"
  - "python/tests/test_udm.py"
  - "python/tests/test_bus.py"
---

# Unified data model and wire contract rules (ADR 0003)

`schemas/udm/v1/udm.schema.json` is the **source of truth** for every object Sentinel handles.
Two mirrors conform to it:

1. Rust: `crates/sentinel-core/src/udm/` (types, `ids`, `integrity`)
2. Python: `python/src/sentinel_cti/udm.py`, `ids.py`, `integrity.py`

Both test suites parse every file in `schemas/udm/v1/examples/` and the reference scenario,
re-serialise them, and validate the result against the schema. The bus payload is
`WireIncident`. The RabbitMQ topology follows the same pattern: `schemas/bus-topology.v1.json`,
`crates/sentinel-bus`, `python/src/sentinel_cti/bus.py`.

## Changing the model
- Schema first, then both mirrors, examples and (if needed) the reference generator, **in one commit**.
- Additive optional field → same `udm_version`. Anything else (rename, remove, type change, new
  required field, semantics change) → new `schemas/udm/v<N+1>/` beside the old one, and the
  consumer reads both until the producer has rolled out.
- Both sides reject unknown fields. A change only one side knows about must fail tests.
- Integrity rules and violation codes are identical in both languages. A new rule gets a new code
  in the plan/ADR table, an implementation and a mutation test **on both sides**.
- Quorum-queue arguments can't change in place, so a topology change needs a migration plan.
