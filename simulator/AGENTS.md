# AGENTS.md: simulator/ (the emitter)

The simulator is the monitored organisation. It generates benign telemetry and planted attacks,
and **emits them across the Docker network to RabbitMQ**, which delivers them to the Rust normaliser.
It also writes the ground truth, to the restricted volume only. Structure and rationale:
`docs/emitter-structure.md`. Topology: ADR 0005.

## Contract
- Publish CloudEvents 1.0 (AMQP binding) to exchange `sentinel.raw`, routing key
  `raw.<source_type>`. `data` is the **source-native** record (Sysmon, Windows Security,
  CloudTrail, …), never pre-normalised. Normalisation is the code under test.
- Every event `type`/`source`/`id` follows `schemas/` (canonical envelope); IDs are deterministic
  (`udm_ids`), and `origin` is `synthetic`.
- Ground truth (`Scenario` documents) is written only to `data/restricted_ground_truth/`. It never
  goes on the bus, and is never referenced from emitted data.

## Rules
`.agents/rules/simulator.md`, `python.md`, `data.md`, `security.md`.
- One seed drives the world, generators and scheduler. All time comes from the simulation clock.
- Reserved names and RFC 5737 IPs only; fake hashes; no real people or organisations.
- Use the broker credentials scoped to publishing on `sentinel.raw`. Nothing else is reachable.

## Done
Determinism test (same seed gives identical output), every record validates against `schemas/`,
and every ground-truth reference resolves to an emitted record.
