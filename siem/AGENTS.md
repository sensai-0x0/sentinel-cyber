# AGENTS.md: siem/ (data side: sources, read configuration, incoming and processed data)

- `config/sources.yaml` documents which Rust normaliser handles each source type (from an
  OpenSearch index or the `raw.<source_type>` routing key). The Rust registry is the authority.
- The production read path (point-in-time + `search_after`, checkpoints) is configured in the
  `opensearch` section of `sentineld`'s JSON configuration (plan 0007 §6.2, phase P9).
- `incoming/synthetic/` holds committed synthetic data (labelled scenarios, adversarial cases).
  Everything else in `incoming/` and `processed/` is git-ignored.
- In the running system the simulator emits over the Docker network and RabbitMQ delivers the
  events to the normaliser. Files here are for the harness, replay and fixtures.

## Rules
`.agents/rules/data.md` and `security.md` (and `detection-engineering.md` and `evals.md` for scenarios).
- Validate with `cargo run -q -p sentinel-eval -- validate siem/incoming`. A hook does it on write.
- Reserved names, RFC 5737 IPs, fake hashes, `origin: synthetic`, deterministic IDs.
- Ground truth for simulator runs belongs in the restricted ground-truth volume, not here.
  Committed reference scenarios are the only labels in git, and agents under evaluation must not
  be given them as input.
