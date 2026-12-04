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
| Time | UTC, six fraction digits. Unix nanoseconds or RFC 3339 with a zone (offsets converted). Missing, zone-less, out of range or a leap second (`:60`) → the observed time, flagged `sentinel.log.time_invalid`. |
| Severity | OpenTelemetry numbers: TRACE 1, DEBUG 5, INFO 9, WARN 13, ERROR 17, FATAL 21. Rust levels, level names and Python level numbers all map. Every number maps: below 0 → TRACE, 50 or more (however large) → FATAL. An unknown name → INFO, flagged. |
| Unsafe characters | Controls, line separators and every invisible character (Unicode format characters: bidi marks, zero-width characters, tag characters, soft hyphen, …; and every other default-ignorable code point: fillers such as U+3164, variation selectors) become U+FFFD (tab, CR, LF a space). JSON escaping means no input can start a new line. Flagged `sentinel.log.sanitised`. |
| Length | Body 1024 characters, string values 256, scope 128; cut with `…`, flagged `sentinel.log.truncated`. Python input over 64 KiB is withheld (the handler keeps under it). |
| Keys | Lowercase dotted words (`incident_id`, `server.port`), at most 64 bytes and 32 per record. Other keys are dropped and counted in `sentinel.log.dropped_attributes`. `sentinel.log.*` is reserved. |
| Secret keys | A key holding a secret stem becomes `[redacted]`, flagged `sentinel.log.redacted`. Stems match inside the key with `.` and `_` removed (`password`, `secret`, `token`, `apikey`, `privatekey`, `accesskey`, `sessionid`, `credential`, `cookie`, `bearer`, `authorization`, …), so `accesstoken` and `pass_word` match. Short stems (`pass`, `pwd`, `auth`, `jwt`, `dsn`) match inside one word only; `author*` and `passed`/`passes`/`passing` are not secrets, and a number under `tokens` (LLM usage) stays. A key whose last word is `key` (`encryption_key`, `ssh_key`, `key`) is key material unless the word before names a lookup key (`routing`, `partition`, `sort`, `cache`, `idempotency`, `dedup`); `signature` is a secret word. |
| Credentials in text | Anywhere in a string value or the body, after cleaning, in any case: named secrets (`password=…`, `Password=…;` in a connection string, `?access_token=…`, `"bearer":"…"`, `X-Api-Key: …`, `Authorization: <scheme> …`, `password => …`, `password := …`, with any whitespace around the delimiter: a secret stem in the name, as for keys), long command-line flags (`--password …`, `--api-token …`; not when the value is another `--` flag), `Bearer`/`Basic` + token (after a space, `%20`, `:` or `=`), `token=`/`token:`, JWTs, URL user info (`scheme://user@`, `scheme://user:password@`, `scheme://:password@`), GitHub, GitLab, Slack, Stripe-style, `sk-`, `npm_` and `hf_` tokens, AWS key ids, Google API keys, PEM headers. A value holding one becomes `[redacted]`; in the body each one is replaced in place (for a named secret, only its value). Flagged `sentinel.log.redacted`. The scan reads 512 characters past each cut, so a credential the cut would halve is still found, and a credential still running where that read stops is withheld to the end. The scan's work is linear in the text. |
| Event content | Keys with an event-content word (`raw`, `payload`, `body`, `content`, `query`, `cmd`, `command`, `commandline`, `original`, `prompt`, `url`) or segment (`data`, `record`, `user_agent`, `http_user_agent`, `message`, `msg`, `text`; so `message_id` stays) become `[redacted]`. Arrays and objects become `[structured]`. |
| Labels | Keys with a label stem inside a word (`seed`, `scenario`, `label`, `verdict`, `malicious`, `planted`, `indicator`, so `randomseed` matches), `ground_truth` or `random_state` across words, or a label word (`ground`, `truth`, `expected`, `rng`, `ioc`, `iocs`) become `[redacted]`: labels are secrets too. |
| Trace context | `trace_id` (32 hex) and `span_id` (16 hex) become W3C Trace Context fields; invalid ones are dropped and flagged. |
| Unreadable input | An ERROR line saying so, with the input's length only (FATAL if the input began with a FATAL level). |
| Normaliser panic | Through the Python binding: an ERROR line flagged `sentinel.log.panicked`, never the payload. |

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
  second. Panics over that limit are counted in `suppressed_panics()` (for a metric) and reported
  by the next line written, whatever it is, as `sentinel.log.suppressed_panics`.
- Tests capture lines with `MemorySink`.

## Python

```python
import logging
import sentinel_log

sentinel_log.configure("sentinel-cti", "0.1.0")  # once, at start-up; idempotent
logging.getLogger(__name__).warning("bundle rejected", extra={"reject_code": "integrity"})
```

- Object text never reaches a line: `str(obj)` can be event content.
  - `extra` fields become attributes. A value that is not a JSON scalar is sent as `<TypeName>`.
    Containers become `[structured]`.
  - A message that is not a `str` becomes `<TypeName>`. Format arguments are mapped before
    `msg % args`: `str`, `int`, `float`, `bool` and `None` keep their stdlib formatting (subclasses
    reduced to the base value), anything else becomes `<TypeName>`.
  - An exception adds `exception.type` only; its message and traceback are not logged.
- The handler never raises at the call site. A record that cannot be formatted (`"%(user)s"` with
  the wrong mapping, an argument whose `__str__` raises) keeps its format string; anything else
  that fails writes a schema-valid ERROR line built by the normaliser at start-up.
- The handler keeps its input under the 64 KiB cap: text cut a little past the normaliser's limits,
  32 extras (31 with an exception), keys the normaliser would drop (anything but a `str` of
  lowercase dotted words of at most 64 bytes) dropped and counted, lone surrogates replaced,
  ASCII-only JSON, `level` first. Only escaped astral-heavy text can still
  exceed the cap; then long string values are sent as `<str withheld>`.
- `SENTINEL_LOG` is a level name (`debug`, `info`, `warning`, `error`).
- `configure(..., capture_warnings=True)` routes `warnings` through logging. It is off by default:
  a warning quotes the source line that raised it.
- The package is a uv workspace member built by maturin (pinned exactly in `pyproject.toml`);
  `uv sync` rebuilds it when the Rust changes.

## Tests

| Test | Proves |
|---|---|
| `vectors/normalise.json` | Conformance cases (hostile on purpose). `tests/vectors.rs` and `python/tests/test_vectors.py` both compare whole records, so the binding cannot drift. |
| `tests/layer.rs` | Span fields are inherited, trace context lifted, severities mapped, huge `Display` values bounded while formatting, credentials in the message and across the cut redacted. |
| `tests/schema.rs` | The schema refuses every character the normaliser neutralises. |
| `tests/panic_hook.rs` | A std slicing panic that quotes its string leaves no trace of it in the log. |
| `tests/panic_suppressed.rs` | Panics over the rate limit are counted and reported by the next line. |
| `src/secrets.rs` (unit, property) | The credential scanner finds each shape, keeps look-alikes (`max_tokens=512`, `the token expired`), withholds a credential cut at the scan horizon, does linear work on repeated adversarial units, never panics, and returns sorted, disjoint spans. |
| `python/tests/test_handler.py` | Records and `extra` become schema-valid lines; objects, exceptions and secrets do not leak; a forged line cannot be injected; the handler never raises; every fallback line is schema-valid; one huge field never loses the record. |

Gates: `cargo test`, `pytest log`, `mypy log`, `ruff check`, `ruff format` (`scripts/verify.sh`).
