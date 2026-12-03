---
name: contract-change
description: Safely change the unified data model (schemas/udm), the WireIncident bus payload, or the RabbitMQ topology. Keeps the schema (source of truth), the Rust and Python mirrors, integrity rules, examples and the reference generator in step, and makes the version decision explicit.
argument-hint: "<the change, e.g. 'add optional asset owner to Entity'>"
---

# UDM / contract change: $ARGUMENTS

Read `.claude/rules/wire-contract.md`, `docs/adr/0003-unified-data-model.md` and
`docs/adr/0002-rabbitmq-message-bus.md`.

1. **Classify.** Additive and optional → same `udm_version`. Anything else → new
   `schemas/udm/v<N+1>/`, with the consumer reading both until rollout. Write down the decision first.
2. **Schema first**: `schemas/udm/v1/udm.schema.json`.
3. **Rust**: `crates/sentinel-core/src/udm/` (types; `ids` if identity changes; `integrity` if a
   reference changes).
4. **Python**: `python/src/sentinel_cti/udm.py` (and `ids.py` / `integrity.py`).
5. **Integrity**: a new cross-reference gets a new violation code, added to the table in
   ADR 0003 / plan 0001, implemented on both sides, with a mutation test on both sides.
6. **Examples and data**: update `scripts/synthetic/reference_scenario.py` and re-run it.
   Hand-written scenarios that the change affects must be migrated in the same commit.
7. **Topology**: quorum-queue arguments can't change in place, so write the migration.
8. `scripts/verify.sh` (all scopes, including `data`), then `contract-guardian` review. Roll out
   the consumer first, then the producer.
