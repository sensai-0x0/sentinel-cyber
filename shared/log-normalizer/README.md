# sentinel-log: the shared log normaliser

Every Sentinel service, Rust or Python, writes the same log line. One Rust crate decides what that
line is; Rust services reach it through `tracing`, Python services through `logging` and a PyO3
binding. So there is one implementation of time handling, severity, sanitising and redaction, and
the two languages cannot drift.

```
Rust service ── tracing macros ──► SentinelLayer ──┐
                                                    ├─► normalise() ──► one JSON line (stderr)
Python service ── logging ──► SentinelHandler ──────┘   (Rust, this crate)
                              (sentinel_log._native, PyO3)
```

## The line

`schemas/log/v1/log-record.schema.json` is the source of truth. Field names follow the
OpenTelemetry Logs Data Model in `snake_case`:

```json
{"log_version":1,"timestamp":"2026-12-04T00:00:00.123456Z","observed_timestamp":"2026-12-04T00:00:00.123460Z",
 "severity_number":9,"severity_text":"INFO","body":"epoch committed","scope":"sentinel_pipeline::pipeline",
 "resource":{"service.name":"sentineld","service.version":"0.1.0"},
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","attributes":{"epoch_id":41,"records":512}}
```

| Rule | What the normaliser does |
|---|---|
| Time | UTC, six fraction digits. Unix nanoseconds or RFC 3339 with a zone (offsets converted). Missing, zone-less or out of range → the observed time, flagged `sentinel.log.time_invalid`. |
| Severity | OpenTelemetry numbers: TRACE 1, DEBUG 5, INFO 9, WARN 13, ERROR 17, FATAL 21. Rust levels, level names and Python level numbers all map. Unknown → INFO, flagged. |
| Unsafe characters | Controls, bidi overrides, zero-width and line separators are replaced (tab, CR, LF by a space). JSON escaping means no input can start a new line. Flagged `sentinel.log.sanitised`. |
| Length | Body 1024 characters, string values 256, scope 128; cut with `…`, flagged `sentinel.log.truncated`. Python input over 64 KiB is withheld. |
| Keys | Lowercase dotted words (`incident_id`, `server.port`), at most 64 bytes and 32 per record. Other keys are dropped and counted in `sentinel.log.dropped_attributes`. `sentinel.log.*` is reserved. |
| Secrets | Keys naming a secret (`password`, `token`, `api_key`, `cookie`, `seed`, …) and values shaped like a credential (`Bearer …`, JWTs, PEM headers, cloud and Git tokens) become `[redacted]`, flagged `sentinel.log.redacted`. |
| Event content | Keys naming event content (`command_line`, `raw_data`, `payload`, `user_agent`, `query`, …) become `[redacted]`. Arrays and objects become `[structured]`. |
| Trace context | `trace_id` (32 hex) and `span_id` (16 hex) become W3C Trace Context fields; invalid ones are dropped and flagged. |
| Unreadable input | An ERROR line saying so, with the input's length only. |

The normaliser is a safety net, not a licence. Log identifiers, counts and codes; never event
content (`.agents/rules/security.md`).

## Rust

```rust
fn main() -> anyhow::Result<()> {
    sentinel_log::init("sentineld", env!("CARGO_PKG_VERSION"))?; // first thing: subscriber + panic hook
    let epoch = tracing::info_span!("epoch", epoch_id = 41_u64);
    let _e = epoch.enter();
    tracing::info!(records = 512_u64, "epoch committed"); // inherits epoch_id
    Ok(())
}
```

- Library crates use only `tracing`. Only a binary calls `init`.
- `SENTINEL_LOG` filters by level and target, in `tracing` `Targets` syntax: `info`, or
  `warn,sentinel_pipeline=debug`. An unreadable value falls back to `info` and says so.
- `init` installs the content-free panic hook: a panic logs `code.filepath`, `code.lineno` and the
  thread name, never the payload (std payloads can quote the data being processed), at most 10 a
  second.
- Tests capture lines with `MemorySink`.

## Python

```python
import logging
import sentinel_log

sentinel_log.configure("sentinel-cti", "0.1.0")  # once, at start-up; idempotent
logging.getLogger(__name__).warning("bundle rejected", extra={"reject_code": "integrity"})
```

- `extra` fields become attributes. A value that is not a JSON scalar is sent as `<TypeName>`, never
  `str(value)`. Containers become `[structured]`.
- An exception adds `exception.type` only; its message and traceback are not logged.
- `SENTINEL_LOG` is a level name (`debug`, `info`, `warning`, `error`).
- The package is a uv workspace member built by maturin; `uv sync` rebuilds it when the Rust
  changes.

## Tests

| Test | Proves |
|---|---|
| `vectors/normalise.json` | Conformance cases (hostile on purpose). `tests/vectors.rs` and `python/tests/test_vectors.py` both compare whole records, so the binding cannot drift. |
| `tests/layer.rs` | Span fields are inherited, trace context lifted, severities mapped, huge `Display` values bounded while formatting. |
| `tests/panic_hook.rs` | A std slicing panic that quotes its string leaves no trace of it in the log. |
| `python/tests/test_handler.py` | Records and `extra` become schema-valid lines; objects, exceptions and secrets do not leak; a forged line cannot be injected. |

Gates: `cargo test`, `pytest log`, `mypy log`, `ruff check`, `ruff format` (`scripts/verify.sh`).
