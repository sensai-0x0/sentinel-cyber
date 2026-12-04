# AGENTS.md: crates/ (Rust: high-performance read, normalisation, detection, harness)

The hot path. Everything here must keep up with the SIEM, never lose a Critical, and explain
every decision. This area is separate from the Python agent network on purpose: it is
deterministic, fast and exhaustively tested; the agents reason on its output.

## Where events come from
- **Development and harness:** the simulator emits CloudEvents across the Docker network. RabbitMQ
  delivers them on `sentinel.raw` (routing key `raw.<source_type>`), and the normaliser consumes them.
- **Production:** OpenSearch, read with point-in-time + `search_after`.
- Both arrive through one `Source` trait (`AmqpSource`, `OpenSearchSource`), so normalisation code
  is identical on both paths (ADR 0005).

## Crates
| Crate | Role |
|---|---|
| `sentinel-core` | Pure domain: canonical model types (OCSF profile + Sentinel bundle), deterministic IDs, integrity, severity. No I/O, no clock, no async. |
| `sentinel-normalise` | Source-native record → OCSF event. One `Normaliser` impl per source type; unmapped fields preserved |
| `sentinel-ingest` | OpenSearch reader |
| `sentinel-bus` | RabbitMQ topology and publishing (`lapin`) |
| `sentinel-eval` | Harness: `validate` data, `score` predictions against ground truth |
| `sentinel-fingerprint` | Stage S0. Today: the `KnownThreat` enum (`schemas/threats/known-threats.v1.json`) with one stub matcher per threat over normalised OCSF events; the JSON fingerprint engine replaces the stubs in plan 0007 P2 |

## Rules
Read `.agents/rules/rust.md`, `performance.md` (hot path, ADR 0008), `security.md`, and `wire-contract.md` + `data.md` when touching model
types or data. Key points:
- `sentinel-core` stays pure. I/O crates depend on it, never the reverse.
- Bounded channels, timeouts on every network await, backoff with jitter. A malformed record goes
  to the dead-letter queue with a reason; it never panics and never stalls the stream.
- Normalisers never discard data: unmapped source fields go to OCSF `unmapped`, the original to `raw_data`.
- Prefer borrowing (`&str`, `Cow`, `#[serde(borrow)]`) on the hot path; benchmark before optimising.
- `unwrap`/`panic!` are denied outside tests.
- The harness must never see the system under test's internals, and the system under test must
  never see the ground truth.

## Done
`scripts/verify.sh rust` (fmt, clippy `-D warnings`, tests) and `scripts/verify.sh data`.
