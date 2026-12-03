---
paths:
  - "schemas/**"
  - "crates/sentinel-core/src/alert.rs"
  - "crates/sentinel-core/tests/contract.rs"
  - "crates/sentinel-bus/**"
  - "python/src/sentinel_cti/bus.py"
  - "python/tests/test_bus.py"
  - "python/src/sentinel_cti/contract.py"
  - "python/tests/test_contract.py"
---

# Wire contract rules

`TriagedAlert` is the single object that crosses from Rust to Python. It is defined in
three places that must never drift:

1. `crates/sentinel-core/src/alert.rs` — **source of truth**
2. `schemas/triaged-alert.v<N>.schema.json` — language-neutral spec
3. `python/src/sentinel_cti/contract.py` — Pydantic mirror

Both test suites parse the same fixture, `schemas/examples/triaged-alert.v<N>.json`.

The RabbitMQ topology follows the same pattern: `crates/sentinel-bus` (source of truth),
`schemas/bus-topology.v1.json`, `python/src/sentinel_cti/bus.py`. Quorum-queue arguments
cannot be changed in place, so a topology change needs a migration plan.

## Changing the contract
- Additive, optional field → same version; update all three places and the fixture in one commit.
- Anything else (rename, remove, type change, new required field, semantics change) →
  bump `CONTRACT_VERSION`, add new `v<N+1>` schema + fixture beside the old one, and keep
  the consumer able to read both until the producer is fully rolled out.
- Both sides reject unknown fields. A contract change that only one side knows about must
  fail tests, not silently drop data.
- Only `high` and `critical` may appear on the wire. Filtering happens in Rust.
- `triage_reasons` is never empty: an alert with no explanation is a bug.
