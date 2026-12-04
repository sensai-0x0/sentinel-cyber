# sentinel-emitter

The simulator plays the monitored organisation. It generates benign telemetry and planted attacks,
publishes them as CloudEvents to `sentinel.raw` on RabbitMQ, and writes the ground truth to the
restricted volume only. Rules: `AGENTS.md`. Design: `docs/emitter-structure.md`, ADR 0005.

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
