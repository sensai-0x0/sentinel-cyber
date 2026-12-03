---
name: contract-change
description: Safely change the Rust→Python wire contract (TriagedAlert) or the RabbitMQ bus topology. Keeps the Rust source of truth, JSON Schema, Python mirror and shared fixture in step and makes the version-bump decision explicit.
argument-hint: "<the change, e.g. 'add optional asset_criticality field'>"
---

# Contract change: $ARGUMENTS

Read `.claude/rules/wire-contract.md` and `docs/adr/0002-rabbitmq-message-bus.md`.

1. **Classify.** Additive and optional → same version. Anything else (rename, remove, type change,
   new required field, semantic change) → new version. Write the decision and reason down first.
2. **Rust (source of truth)**: `crates/sentinel-core/src/alert.rs` (or `crates/sentinel-bus/src/lib.rs`
   for topology). For a new version, bump `CONTRACT_VERSION`.
3. **Schema**: edit `schemas/triaged-alert.v<N>.schema.json`, or for a new version add `v<N+1>` beside it.
4. **Python mirror**: `python/src/sentinel_cti/contract.py` / `bus.py`. For a new version the
   consumer must accept both versions until the producer is fully rolled out.
5. **Fixture**: update or add `schemas/examples/triaged-alert.v<N>.json`, and make both contract
   tests cover it.
6. **Topology changes**: quorum-queue arguments cannot be changed in place. Write the migration
   (new queue + shovel or drain-and-redeclare) in the PR description.
7. Run `scripts/verify.sh`, then have `contract-guardian` review. Rollout order: consumer first, then producer.
