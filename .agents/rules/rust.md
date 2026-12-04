---
paths:
  - "crates/**/*.rs"
  - "crates/**/Cargo.toml"
  - "shared/**/*.rs"
  - "shared/**/Cargo.toml"
  - "Cargo.toml"
---

# Rust rules (ingest, triage, fingerprinting)

The Rust side is the hot path. It must keep up with the SIEM, never lose a Critical, and
explain every decision it makes.

## Crate boundaries
- `sentinel-core` is **pure**: domain types, severity, scoring maths, fingerprint evaluation.
  No `tokio`, no network, no filesystem, no clock reads (pass `DateTime<Utc>` in). This is what
  makes it exhaustively testable and benchable.
- I/O crates (`sentinel-ingest`, `sentinel-bus`, later `sentineld`) depend on `core`, never
  the reverse. Add a new crate rather than leaking I/O into `core`.
- Shared dependency versions go in `[workspace.dependencies]`; members use `dep.workspace = true`.

## Errors
- Libraries: one `thiserror` enum per crate, variants carry context (`#[error("... {index}")]`)
  and `#[from]` the underlying source. Do not stringify errors (`map_err(|e| e.to_string())`).
- Binaries may use `anyhow` at the top level only.
- `unwrap`/`panic!` are denied by workspace lints outside tests. `expect` is allowed only for
  true invariants, with a message stating the invariant.
- A malformed SIEM document is **data, not an error**: route it to a dead-letter path with the
  reason, increment a metric, keep going. Never let one bad event stall the stream.

## Types
- Parse, don't validate: newtypes for IDs (`AlertId`, `TechniqueId`) with `TryFrom<&str>`
  so an invalid ATT&CK ID cannot be constructed.
- Enums over strings and bools. `#[non_exhaustive]` on public enums that will grow.
- Detection loops are `DetectionLoop::{Inner, Middle, Outer}` with `as_str()` → `"inner"` etc.
  (ADR 0010). Never `Loop`, `InnerLoop` or `inner_loop`; a field is `detection_loop`.
- Wire types derive `Serialize, Deserialize` with `#[serde(deny_unknown_fields)]`; see
  `wire-contract.md` before touching them.
- Implement `Debug` by hand for anything holding a credential — print `<redacted>`.

## Async and throughput
- `tokio` multi-thread runtime. Bounded `mpsc` channels between stages — **never unbounded**;
  back-pressure is a feature.
- No blocking calls on the runtime: CPU-heavy fingerprint evaluation goes to
  `spawn_blocking` or a `rayon` pool sized explicitly.
- OpenSearch paging: point-in-time + `search_after`; never `from`/`size` deep paging, never
  the scroll API for new code. Checkpoint the last sort value so restarts resume, not replay.
- Every `.await` on the network has a timeout. Retries use exponential backoff with jitter
  and a cap.
- Prefer `&str`/`Cow` and `Bytes` on hot paths; measure with `criterion` before optimising.

## RabbitMQ (`lapin`)
- Publisher confirms on. `message_id` = incident `id`, `delivery_mode` = persistent, the
  `x-udm-version` header set. Route via `sentinel_bus::routing_key(severity)` (a `SentinelSeverityId`: Sentinel never assigns Fatal); `None`
  means the alert must not be published.
- If the broker is down, buffer in a bounded channel and apply back-pressure upstream. Never drop.

## Observability
- `tracing` everywhere, structured fields not interpolated strings:
  `info!(incident_id = %id, severity = ?sev, "incident forwarded")`.
- Never log raw event bodies at `info` or above — they contain PII and attacker-controlled
  text. Log IDs.

## Tests
- Unit tests next to code in `#[cfg(test)] mod tests`. Integration tests in `crates/*/tests/`.
- Property tests (`proptest`) for scoring and severity monotonicity: adding evidence must
  never lower severity.
- OpenSearch integration tests are `#[ignore]` by default and run against a container.

## Done means
`cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` all pass.
