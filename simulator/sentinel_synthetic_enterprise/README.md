# Sentinel Layer - Synthetic Enterprise Simulation Pack

This package consolidates the agreed requirements and implementation direction for the
seven-day, 500-endpoint Australian enterprise simulation.

## Contents

- `docs/feature-specification.md` - product requirements, architecture, three loops,
  threat narratives, OpenCTI policy, evaluation and delivery plan.
- `docs/emitter-implementation.md` - recommended emitter architecture and Wazuh integration.
- `schemas/event.schema.json` - canonical synthetic event envelope.
- `schemas/ground-truth.schema.json` - evaluator-only scenario labels.
- `examples/events.jsonl` - illustrative synthetic events (not a complete dataset).
- `emitter/emitter.py` - minimal deterministic JSONL emitter starter.
- `config.example.yaml` - initial simulation configuration.

## Important

This is a specification and starter implementation, not a finished or production-ready
security product. The emitter example generates benign illustrative events only.
Threat scenarios should be implemented as harmless synthetic event sequences, not by
performing real compromise, persistence, exploitation or data-exfiltration activity.

Ground truth must be stored separately from detection telemetry and must never be
indexed into the OpenSearch indices accessible to Sentinel's detection services.
