# ADR 0001: Rust for ingest/triage, Python for OpenCTI, joined by a versioned contract

- Status: Accepted (bus choice: Proposed)
- Date: 2026-12-03

## Context
The ingest side must sustain high event rates with predictable latency. The OpenCTI side
must track a fast-moving platform whose official SDK, `pycti`, is Python-only and versioned
in lock-step with the server.

## Decision
- Rust workspace for ingest, normalisation, triage and fingerprinting, using the official
  `opensearch` crate (rustls TLS).
- Python package `sentinel-cti` using `pycti`, run as an OpenCTI connector that sends STIX
  bundles.
- One wire type, `TriagedAlert`, defined in Rust and mirrored in Python + JSON Schema, with a
  shared fixture both test suites parse.
- Hand-off over a durable bus. Proposed: NATS JetStream (single binary, at-least-once,
  replay, consumer acks). To be confirmed in ADR 0002 once load numbers exist.

## Consequences
- Two toolchains in CI. Mitigated by a shared contract test and one `CLAUDE.md`.
- No PyO3 coupling: each side deploys and scales independently.
- Contract changes need discipline. `.claude/rules/wire-contract.md` covers it.
