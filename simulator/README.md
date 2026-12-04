# Sentinel simulator (the emitter)

A synthetic organisation that produces source-native telemetry for nine sources, wrapped in
CloudEvents 1.0, for Sentinel's pipeline to normalise and detect on. Ground truth is written only
to the restricted volume. Rules and layout: `AGENTS.md`. Design: `../docs/emitter-structure.md`.

```bash
export SENTINEL_SIM_SEED=...   # from your secret store; see AGENTS.md, "Labels and the seed"
uv run sentinel-emitter check  # load config/, build the world, check every scenario fits the run
uv run sentinel-emitter emit   # not built yet: says so and stops
```

Before passing any dataset on, run `scripts/data/process_dataset.py` (repository root) to drop
label material and get a schema-inconsistency report.
