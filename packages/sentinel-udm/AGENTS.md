# AGENTS.md: packages/sentinel-udm (shared Python mirror of the canonical model)

Pydantic models, deterministic IDs and integrity checks shared by every Python project
(simulator, analysis agents, OpenCTI connector). Mirrors `schemas/` exactly. The Rust mirror is
`crates/sentinel-core`.

## Rules
`.agents/rules/wire-contract.md`, `python.md`. No I/O and no network clients here: models,
IDs and pure checks only. Every change is paired with the schema and the Rust mirror, and must
pass the drift tests that compare the models to the schema.
