# AGENTS.md: simulator/ (the emitter)

The simulator is the monitored organisation. It generates benign telemetry and planted attacks,
and **emits them across the Docker network to RabbitMQ**, which delivers them to the Rust normaliser.
It also writes the ground truth, to the restricted volume only. Structure and rationale:
`docs/developer/emitter-structure.md`. Topology: ADR 0005.

## Contract
- Publish CloudEvents 1.0 (AMQP binding) to exchange `sentinel.raw`, routing key
  `raw.<source_type>`. `data` is the **source-native** record (Sysmon, Windows Security,
  CloudTrail, …), never pre-normalised. Normalisation is the code under test.
- Every event `type`/`source`/`id` follows `schemas/` (canonical envelope); IDs are deterministic
  (`udm_ids`), and `origin` is `synthetic`.
- Ground truth (`Scenario` documents) is written only to `data/restricted_ground_truth/`. It never
  goes on the bus, and is never referenced from emitted data.

## Labels and the seed
The seed and the exact scenario plan are label material, so neither is ever committed.
```bash
# once, on the machine that generates (keep it in your secret store, not in git or .env.example)
export SENTINEL_SIM_SEED="$(python3 -c 'import secrets; print(secrets.randbits(64))')"
```
`config/scenarios.yaml` holds only day ranges and time windows; `emitter/schedule.py` draws the exact
times and the malicious indicator from the seed. The dataset in `sentinel_event_logs_dataset/` is
**retired**: its labels are in git history. `scripts/check_sensitive.py` (verify gate, Claude hook,
`scripts/git-hooks/pre-commit` and `pre-push`) refuses ground truth, seeds, exact scenario times and
secrets, including in commits that a later commit deleted them from. The seed never appears in
`repr()`, dumps or error messages; never pass it on a command line.

## Layout
One emitter, one config, one entry point.

| Path | What |
|---|---|
| `emitter/` | The emitter package: world, clock, generators, schedule, CloudEvents envelope |
| `emitter/main.py` | Entry point `sentinel-emitter`: benign telemetry to NDJSON or `--broker` (scenarios not built yet) |
| `emitter/publishers/` | NDJSON and RabbitMQ publishers |
| `config/` | The only configuration: `generation.yaml`, `organisation.yaml`, `scenarios.yaml` |
| `tests/` | Seed and schedule secrecy, entry point, generators, envelope schema, ID parity with `udm_ids` |

Data leaving the simulator for anyone but the harness goes through
`scripts/data/process_dataset.py` first: it drops labels and reports any record that differs from
the CloudEvents + OCSF base (`reports/data/`).

## Rules
`.agents/rules/simulator.md`, `python.md`, `data.md`, `security.md`.
- One seed (secret, from `SENTINEL_SIM_SEED`) drives the world, generators and scheduler. All time
  comes from the simulation clock.
- Reserved names and RFC 5737 IPs only; fake hashes; no real people or organisations.
- Use the broker credentials scoped to publishing on `sentinel.raw`. Nothing else is reachable.

## Done
Determinism test (same seed gives identical output), every record validates against `schemas/`,
and every ground-truth reference resolves to an emitted record.
