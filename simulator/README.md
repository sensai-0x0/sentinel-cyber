# sentinel-emitter

The simulator plays the monitored organisation. It generates benign telemetry and planted attacks,
publishes them as CloudEvents to `sentinel.raw` on RabbitMQ, and writes the ground truth to the
restricted volume only. Rules: `AGENTS.md`. Design: `docs/developer/emitter-structure.md`, ADR 0005.

```
simulator/
├── emitter/      the package: world/, generators/, clock/, envelope, schedule
├── config/       organisation.yaml, generation.yaml, scenarios.yaml
├── tests/        determinism, seed hygiene and generator checks
└── data/         git-ignored: datasets, synthetic output, restricted ground truth
```

```bash
cd simulator
uv run pytest
```

## Run

The seed is label material: it comes from the environment, never from a flag or a file.

```bash
cd simulator
export SENTINEL_SIM_SEED="$(python3 -c 'import secrets; print(secrets.randbits(64))')"

# A day of NDJSON (stdout by default, or --output PATH).
uv run sentinel-emitter --days 1 --output events.ndjson

# Or publish CloudEvents to sentinel.raw on RabbitMQ.
export SENTINEL_EMITTER_AMQP_URL="amqp://simulator:...@rabbitmq:5672/sentinel"
uv run sentinel-emitter --broker
```

`--speed X` paces simulated time at `X` seconds per wall second; the default is as fast as the
publisher accepts. `--start-day N` and `--days N` select a slice of the configured run.

Benign telemetry only for now: the scenario emitters and the restricted ground-truth writer are
not implemented yet, so the command says so at startup and never writes labels.

The broker path has an opt-in integration test. Point it at a live broker and run:

```bash
SENTINEL_EMITTER_AMQP_URL="amqp://user:pass@host:5672/%2f" uv run pytest -q -m integration
```

Before passing any dataset on, run `scripts/data/process_dataset.py` (repository root) to drop
label material and get a schema-inconsistency report.
