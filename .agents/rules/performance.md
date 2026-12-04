---
paths:
  - "crates/sentinel-ingest/**"
  - "crates/sentinel-pipeline/**"
  - "crates/sentinel-normalise/**"
  - "crates/sentinel-fingerprint/**"
  - "crates/sentinel-triage/**"
  - "crates/sentinel-score/**"
  - "crates/sentinel-bus/**"
  - "crates/**/benches/**"
---

# Hot-path performance rules (ADR 0008 stages S0 and S1)

Rust speed is what lets every event be examined, so the expensive tiers see very few. These rules
protect that. `rust.md` still applies.

## Budgets (ADR 0008; change them there, not here)
- S0: p99 ≤ 50 µs per event. S1: p99 ≤ 1 ms per scored item.
- A PR that touches a hot-path crate runs its criterion benches. A regression > 10% fails review
  unless the PR explains and accepts it.

## Measure, don't guess
- Benchmarks live in `crates/<crate>/benches/` (criterion) on realistic inputs: the reference
  scenario, adversarial cases, and a 1 MB command line.
- Profile (`cargo flamegraph`, `perf`) before optimising. Put the evidence in the PR.

## Allocation and copying
- Borrow, don't clone, on the per-event path. Parse with `serde` into borrowed types where possible.
- Pre-size collections. Reuse buffers per worker. No `format!` on the per-event path except for
  error and reason text.
- Intern repeated strings (hostnames, users, fingerprint IDs).

## Bounded everything
- Every per-entity structure (sequence state, risk, sketches, dedup windows) has a size bound and
  an eviction policy, tested at 10M entities. Unbounded growth is a denial-of-service bug (AML.T0046).
- Every decoder has an output-size limit (no decompression or base64 bombs).
- Regexes use the `regex` crate (linear time). No backtracking engines on attacker-controlled input.

## Concurrency
- No locks on the per-event path; shard state by entity key across workers.
- Back-pressure, not buffering: bounded channels and RabbitMQ prefetch.
- `unsafe` needs a `// SAFETY:` comment, a test, and a reviewer.

## Correctness first
- An optimisation that changes output fails the golden tests. Determinism is part of correctness:
  the same input yields byte-identical incidents.
- Failure is open: a panic or timeout in S0 or S1 forwards at rule severity with a reason; it never
  drops the event.
