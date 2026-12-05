---
name: contract-change
description: Safely change the canonical model (schemas/udm, OCSF/STIX/CloudEvents profile), the bus payloads, or the RabbitMQ topology. Keeps the schema (source of truth), the Rust and Python mirrors, integrity rules, examples and the reference generator in step, and makes the version decision explicit.
argument-hint: "<the change, e.g. 'add optional asset owner to Entity'>"
---

# Canonical model / contract change: $ARGUMENTS

Read `.claude/rules/wire-contract.md`, `docs/adr/0003-unified-data-model.md`, `docs/adr/0006-canonical-model-on-industry-standards.md` and
`docs/adr/0002-rabbitmq-message-bus.md`.

1. **Classify.** Additive and optional → same `udm_version`. A tightening that every in-repository
   producer already satisfies, of a version no outside consumer reads → same `udm_version`, with a
   schema changelog entry (date, what narrowed, evidence, rollout: consumers first). Anything else →
   new `schemas/udm/v<N+1>/`, with the consumer reading both until rollout
   (`.agents/rules/wire-contract.md`). Write down the decision first.
2. **Schema first**: `schemas/udm/v2/udm.schema.json`. Prefer an existing OCSF/STIX attribute to a new
   field; run `python3 -I scripts/check_ocsf_profile.py` to prove the profile still matches OCSF.
3. **Rust**: `crates/sentinel-core/src/udm/` (types; `ids` if identity changes; `integrity` if a
   reference changes).
4. **Python**: `packages/sentinel-udm` (`sentinel_udm` models, `ids`, `integrity`, `bus`).
5. **Integrity**: a new cross-reference gets a new violation code, added to the table in
   `docs/developer/data-model.md` §8 (Integrity v2), implemented on both sides, with a mutation test on both sides.
6. **Examples and data**: update `scripts/synthetic/reference_scenario.py` and re-run it. If
   normalisation changes, its mapping functions and `crates/sentinel-normalise` change together.
   Hand-written scenarios that the change affects must be migrated in the same commit.
7. **Topology**: quorum-queue arguments can't change in place, so write the migration.
8. `scripts/verify.sh` (all scopes, including `data`), then `contract-guardian` review. Roll out
   the consumer first, then the producer.
