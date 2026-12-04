//! The normaliser: one raw log event in, one sanitised [`LogRecord`] out. Infallible by design: a
//! logger must never lose a line or crash its service, so every problem becomes a flag attribute.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, SecondsFormat, Timelike, Utc};
use serde::Deserialize;
use serde_json::{Map, Number, Value};

use crate::record::{LOG_VERSION, LogRecord, Resource, Severity};
use crate::secrets::{SECRET_STEMS, secret_spans};

/// Longest body kept, in characters. Longer bodies are cut on a character boundary.
pub const MAX_BODY_CHARS: usize = 1024;
/// Longest string attribute value kept, in characters.
pub const MAX_VALUE_CHARS: usize = 256;
/// Most caller attributes kept per record. The rest are dropped and counted.
pub const MAX_ATTRIBUTES: usize = 32;
/// Longest attribute key.
pub const MAX_KEY_LEN: usize = 64;
/// Longest scope (Rust target or Python logger name).
pub const MAX_SCOPE_LEN: usize = 128;
/// Largest JSON input accepted from another language. Larger input yields a fallback record.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Characters past a text limit that the credential scan still reads, so a credential cut in
/// half by the limit is still found. Callers that cut text before the normaliser (the `tracing`
/// layer, the Python handler) keep this many characters more than the limit.
pub const SECRET_SCAN_SLACK: usize = 512;

/// What replaces a secret or event-content value.
pub const REDACTED: &str = "[redacted]";
/// What replaces an array or object value: logs carry flat values only.
pub const STRUCTURED: &str = "[structured]";
const ELLIPSIS: char = '\u{2026}';
const REPLACEMENT: char = '\u{FFFD}';

/// Attribute keys the normaliser writes itself; callers cannot set them.
pub mod flag {
    pub const PREFIX: &str = "sentinel.log.";
    pub const DROPPED_ATTRIBUTES: &str = "sentinel.log.dropped_attributes";
    pub const TRUNCATED: &str = "sentinel.log.truncated";
    pub const SANITISED: &str = "sentinel.log.sanitised";
    pub const REDACTED: &str = "sentinel.log.redacted";
    pub const TIME_INVALID: &str = "sentinel.log.time_invalid";
    pub const LEVEL_INVALID: &str = "sentinel.log.level_invalid";
    pub const TRACE_INVALID: &str = "sentinel.log.trace_invalid";
    pub const INPUT_INVALID: &str = "sentinel.log.input_invalid";
    /// The normaliser itself panicked on this record; the line is a content-free stand-in.
    pub const PANICKED: &str = "sentinel.log.panicked";
    /// Panics the hook's rate limit suppressed since the previous line (`crate::panic`).
    pub const SUPPRESSED_PANICS: &str = "sentinel.log.suppressed_panics";
}

/// One log event before normalisation, from either language. Python sends it as JSON.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawLog {
    /// Unix time in nanoseconds (integer) or an RFC 3339 string with a zone. Absent or invalid →
    /// the observed time, flagged.
    #[serde(default)]
    pub time: Option<Value>,
    /// A level name (`trace` … `fatal`, `warning`, `critical`) or a Python level number.
    #[serde(default)]
    pub level: Option<Value>,
    #[serde(default)]
    pub message: String,
    /// Rust module target or Python logger name.
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub span_id: Option<String>,
    /// Attributes the caller dropped before sending (the Python handler caps them so its input
    /// stays under [`MAX_INPUT_BYTES`]); added to `sentinel.log.dropped_attributes`.
    #[serde(default)]
    pub dropped_attributes: u64,
    /// The caller cut some text before sending; sets `sentinel.log.truncated`.
    #[serde(default)]
    pub truncated: bool,
}

/// Normalise one raw log event. `observed` is when the normaliser saw it.
#[must_use]
pub fn normalise(raw: RawLog, resource: &Resource, observed: DateTime<Utc>) -> LogRecord {
    let mut flags = Flags {
        dropped: raw.dropped_attributes,
        truncated: raw.truncated,
        ..Flags::default()
    };

    let observed = clamp_year(observed).unwrap_or(DateTime::UNIX_EPOCH);
    let timestamp = raw.time.as_ref().and_then(parse_time).unwrap_or_else(|| {
        flags.time_invalid = true;
        observed
    });
    let severity = match raw.level.as_ref() {
        None => Severity::Info,
        Some(level) => Severity::from_level(level).unwrap_or_else(|| {
            flags.level_invalid = true;
            Severity::Info
        }),
    };
    let body = clean_body(&raw.message, &mut flags);
    let scope = clean_scope(&raw.scope);
    let attributes = clean_attributes(raw.attributes, &mut flags);
    let trace_id = raw.trace_id.as_deref().and_then(|t| {
        let ok = hex_id(t, 32);
        flags.trace_invalid |= ok.is_none();
        ok
    });
    let span_id = raw.span_id.as_deref().and_then(|s| {
        let ok = hex_id(s, 16);
        flags.trace_invalid |= ok.is_none();
        ok
    });

    LogRecord {
        log_version: LOG_VERSION,
        timestamp: format_time(timestamp),
        observed_timestamp: format_time(observed),
        severity_number: severity.number(),
        severity_text: severity.text(),
        body,
        scope,
        resource: resource.clone(),
        trace_id,
        span_id,
        attributes: flags.apply(attributes),
    }
}

/// Normalise one JSON-encoded [`RawLog`] (the Python path). Never fails: input that is too large,
/// not JSON or the wrong shape yields an ERROR record saying so, with no part of the input. If the
/// input starts with a readable `level` (the Python handler writes it first), the record keeps that
/// severity when it is above ERROR, so a FATAL is never reported lower.
#[must_use]
pub fn normalise_json(input: &str, resource: &Resource, observed: DateTime<Utc>) -> LogRecord {
    let parsed = if input.len() > MAX_INPUT_BYTES {
        None
    } else {
        serde_json::from_str::<RawLog>(input).ok()
    };
    let Some(raw) = parsed else {
        let severity = leading_level(input).map_or(Severity::Error, |s| s.max(Severity::Error));
        let raw = RawLog {
            level: Some(Value::from(severity.text())),
            message: "log record could not be read (input withheld)".to_owned(),
            scope: "sentinel_log".to_owned(),
            ..RawLog::default()
        };
        let mut record = normalise(raw, resource, observed);
        record
            .attributes
            .insert(flag::INPUT_INVALID.to_owned(), Value::Bool(true));
        record
            .attributes
            .insert("input.bytes".to_owned(), Value::from(input.len()));
        return record;
    };
    normalise(raw, resource, observed)
}

/// [`normalise_json`] as one JSON line, for callers across a language boundary (the Python
/// binding). A panic inside the normaliser is caught here and becomes a content-free ERROR line
/// flagged `sentinel.log.panicked`, so it never unwinds into the caller. What the panic hook prints
/// is a separate matter: the binding installs the content-free hook ([`crate::install_panic_hook`]).
#[must_use]
pub fn normalise_json_line(input: &str, resource: &Resource, observed: DateTime<Utc>) -> String {
    guarded(resource, observed, || {
        normalise_json(input, resource, observed).to_json_line()
    })
}

fn guarded(resource: &Resource, observed: DateTime<Utc>, f: impl FnOnce() -> String) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        // Built by hand, not through `normalise`, so whatever panicked cannot panic again here.
        let observed = format_time(clamp_year(observed).unwrap_or(DateTime::UNIX_EPOCH));
        LogRecord {
            log_version: LOG_VERSION,
            timestamp: observed.clone(),
            observed_timestamp: observed,
            severity_number: Severity::Error.number(),
            severity_text: Severity::Error.text(),
            body: "log record could not be normalised (input withheld)".to_owned(),
            scope: "sentinel_log".to_owned(),
            resource: resource.clone(),
            trace_id: None,
            span_id: None,
            attributes: BTreeMap::from([(flag::PANICKED.to_owned(), Value::Bool(true))]),
        }
        .to_json_line()
    })
}

/// The severity of an input that begins `{"level": <value>,` (whitespace allowed), read without
/// parsing the rest: the one fact worth keeping from a record that cannot be read.
fn leading_level(input: &str) -> Option<Severity> {
    let rest = input.trim_start().strip_prefix('{')?.trim_start();
    let rest = rest.strip_prefix(r#""level""#)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    // A level is a short number or name; anything longer is not one.
    let window = rest.get(..rest.len().min(48)).unwrap_or(rest);
    let end = window.find([',', '}'])?;
    let value = serde_json::from_str::<Value>(window.get(..end)?).ok()?;
    Severity::from_level(&value)
}

// Independent yes/no facts about one record, each written as its own attribute.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
struct Flags {
    dropped: u64,
    truncated: bool,
    sanitised: bool,
    redacted: bool,
    time_invalid: bool,
    level_invalid: bool,
    trace_invalid: bool,
}

impl Flags {
    fn apply(self, mut attributes: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
        if self.dropped > 0 {
            attributes.insert(
                flag::DROPPED_ATTRIBUTES.to_owned(),
                Value::from(self.dropped),
            );
        }
        for (set, key) in [
            (self.truncated, flag::TRUNCATED),
            (self.sanitised, flag::SANITISED),
            (self.redacted, flag::REDACTED),
            (self.time_invalid, flag::TIME_INVALID),
            (self.level_invalid, flag::LEVEL_INVALID),
            (self.trace_invalid, flag::TRACE_INVALID),
        ] {
            if set {
                attributes.insert(key.to_owned(), Value::Bool(true));
            }
        }
        attributes
    }
}

// --- time ----------------------------------------------------------------------------------

fn parse_time(value: &Value) -> Option<DateTime<Utc>> {
    let parsed = match value {
        Value::Number(n) => {
            let nanos = n.as_i64().filter(|n| *n >= 0)?;
            Some(DateTime::from_timestamp_nanos(nanos))
        }
        // RFC 3339 requires a zone; an offset is converted to UTC. chrono accepts a seconds value
        // of 60 (a leap second, held as a nanosecond count of a second or more); refuse it, since
        // it would format as `:60` and Unix time has no such second.
        Value::String(s) if s.len() <= 64 => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .filter(|t| t.nanosecond() < 1_000_000_000)
            .map(|t| t.with_timezone(&Utc)),
        _ => None,
    };
    parsed.and_then(clamp_year)
}

fn clamp_year(t: DateTime<Utc>) -> Option<DateTime<Utc>> {
    (1970..=9999).contains(&t.year()).then_some(t)
}

/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`: always UTC, always six fraction digits.
fn format_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

// --- text ----------------------------------------------------------------------------------

/// Characters other than controls that are invisible or reorder text: every Unicode 16 format
/// character (general category Cf: soft hyphen, bidi marks and isolates, zero-width characters,
/// invisible operators, interlinear annotation, tag characters, …), the line and paragraph
/// separators, and every `Default_Ignorable_Code_Point` (combining grapheme joiner, Hangul fillers,
/// Khmer inherent vowels, variation selectors, used to smuggle text past a reader, and the
/// unassigned default-ignorable ranges, which a later Unicode version may fill). Inclusive ranges,
/// sorted. `tests/schema.rs` checks the set against the Unicode tables. The schema's `SafeText`
/// pattern refuses the same set (`schemas/log/v1/log-record.schema.json`).
const INVISIBLE: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),
    ('\u{034F}', '\u{034F}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{115F}', '\u{1160}'),
    ('\u{17B4}', '\u{17B5}'),
    ('\u{180B}', '\u{180F}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{2028}', '\u{202E}'),
    ('\u{2060}', '\u{206F}'),
    ('\u{3164}', '\u{3164}'),
    ('\u{FE00}', '\u{FE0F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFA0}', '\u{FFA0}'),
    ('\u{FFF0}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0000}', '\u{E0FFF}'),
];

/// Characters that can forge lines, hide text or reorder it on a terminal.
fn is_unsafe(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    c.is_control() || INVISIBLE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
}

/// How a credential found in text is withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Withhold {
    /// The whole value becomes [`REDACTED`] (attribute values).
    Value,
    /// Each credential becomes [`REDACTED`] and the rest is kept (the body, which says what
    /// happened).
    Spans,
}

/// Replace unsafe characters (whitespace controls become a space), withhold credentials, then cut
/// to `max` characters. The credential scan sees [`SECRET_SCAN_SLACK`] characters past the cut, so
/// a credential that straddles it is still found.
fn clean_text(s: &str, max: usize, withhold: Withhold, flags: &mut Flags) -> String {
    let mut chars: Vec<char> = Vec::with_capacity(s.len().min(max + SECRET_SCAN_SLACK));
    for (n, c) in s.chars().take(max + SECRET_SCAN_SLACK).enumerate() {
        if is_unsafe(c) {
            flags.sanitised |= n < max;
            chars.push(if matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                REPLACEMENT
            });
        } else {
            chars.push(c);
        }
    }
    let spans = secret_spans(&chars, chars.len() >= max + SECRET_SCAN_SLACK);
    if !spans.is_empty() {
        flags.redacted = true;
        if withhold == Withhold::Value {
            return REDACTED.to_owned();
        }
        let mut kept = Vec::with_capacity(chars.len());
        let mut from = 0;
        for span in spans {
            kept.extend(chars.get(from..span.start).unwrap_or_default());
            kept.extend(REDACTED.chars());
            from = span.end;
        }
        kept.extend(chars.get(from..).unwrap_or_default());
        chars = kept;
    }
    if chars.len() > max {
        chars.truncate(max);
        chars.push(ELLIPSIS);
        flags.truncated = true;
    }
    chars.into_iter().collect()
}

/// The body: cleaned, credentials withheld in place, cut to [`MAX_BODY_CHARS`].
fn clean_body(s: &str, flags: &mut Flags) -> String {
    clean_text(s, MAX_BODY_CHARS, Withhold::Spans, flags)
}

fn clean_scope(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .take(MAX_SCOPE_LEN)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

// --- attributes ----------------------------------------------------------------------------

fn valid_key(key: &str) -> bool {
    key.len() <= MAX_KEY_LEN
        && !key.starts_with(flag::PREFIX)
        && key.split('.').all(|seg| {
            let mut chars = seg.chars();
            chars.next().is_some_and(|c| c.is_ascii_lowercase())
                && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

/// Short stems, matched as substrings of one `_`/`.` word only: across words they would match by
/// accident (`ids_needed` holds `dsn`, `group_assignments` holds `pass`).
const SHORT_SECRET_STEMS: &[&str] = &["pass", "pwd", "auth", "jwt", "dsn"];
/// Words that hold a short stem but name no secret. Over-redaction is the safe failure, so this
/// list stays short: a key wrongly redacted can be renamed, a secret logged cannot be unlogged.
const NOT_SECRET_WORDS: &[&str] = &[
    "author",
    "authors",
    "authored",
    "authority",
    "passed",
    "passes",
    "passing",
    "compass",
];
/// Words that name event content, which logs never carry (rules/security.md).
const CONTENT_WORDS: &[&str] = &[
    "raw",
    "payload",
    "body",
    "content",
    "query",
    "cmd",
    "cmdline",
    "commandline",
    "command",
    "original",
    "prompt",
    "url",
];
/// Whole `.` segments that name event content but whose words alone are too common
/// (`message_id`, `msg_count` and `text_len` stay).
const CONTENT_SEGMENTS: &[&str] = &[
    "data",
    "record",
    "user_agent",
    "http_user_agent",
    "event_data",
    "data_base64",
    "message",
    "msg",
    "text",
];
/// Stems that name label material: ground truth, the simulator seed and random state, verdicts
/// and indicators (rules/security.md, "Labels are secrets too"). Matched inside each word
/// (`randomseed`, `scenarioid`); [`LABEL_JOINED_STEMS`] across words too. Not every stem across
/// words: `use_edge` would hold `seed`.
const LABEL_STEMS: &[&str] = &[
    "seed",
    "scenario",
    "groundtruth",
    "randomstate",
    "label",
    "verdict",
    "malicious",
    "planted",
    "indicator",
];
/// Label stems of two words, matched in the key with `.` and `_` removed (`ground_truth`,
/// `random_state`).
const LABEL_JOINED_STEMS: &[&str] = &["groundtruth", "randomstate"];
/// Label words too short to match inside other words: `rng` (random generator state), `ioc`.
const LABEL_WORDS: &[&str] = &["ground", "truth", "expected", "rng", "ioc", "iocs"];
/// Whole words that name a secret without a stem above.
const SECRET_WORDS: &[&str] = &["signature"];
/// Words before a last word `key` that name a lookup key, not key material.
const NOT_SECRET_KEY_KINDS: &[&str] = &[
    "routing",
    "partition",
    "sort",
    "cache",
    "idempotency",
    "dedup",
];

/// Whether the value under `key` is withheld whatever it is. `value` only matters for a token
/// count: `input_tokens: 512` (LLM usage) stays, `input_tokens: "…"` does not.
fn redact_key(key: &str, value: &Value) -> bool {
    let counted = matches!(value, Value::Number(_) | Value::Bool(_));
    let words: Vec<&str> = key
        .split(['.', '_'])
        .filter(|w| !(counted && *w == "tokens"))
        .collect();
    let joined = words.concat();
    SECRET_STEMS.iter().any(|stem| joined.contains(stem))
        || words.iter().any(|w| {
            !NOT_SECRET_WORDS.contains(w) && SHORT_SECRET_STEMS.iter().any(|s| w.contains(s))
        })
        || key_material(&words)
        || words.iter().any(|w| {
            SECRET_WORDS.contains(w)
                || CONTENT_WORDS.contains(w)
                || LABEL_WORDS.contains(w)
                || LABEL_STEMS.iter().any(|s| w.contains(s))
        })
        || LABEL_JOINED_STEMS.iter().any(|s| joined.contains(s))
        || key.split('.').any(|seg| CONTENT_SEGMENTS.contains(&seg))
}

/// A key whose last word is `key` (`encryption_key`, `ssh_key`, `hmac_key`, `key`), unless the
/// word before names a lookup key (`routing_key`, `sort_key`).
fn key_material(words: &[&str]) -> bool {
    match words {
        [.., before, "key"] => !NOT_SECRET_KEY_KINDS.contains(before),
        [.., "key"] => true,
        _ => false,
    }
}

fn clean_attributes(input: Map<String, Value>, flags: &mut Flags) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (key, value) in input {
        if out.len() == MAX_ATTRIBUTES || !valid_key(&key) {
            flags.dropped += 1;
            continue;
        }
        let value = if redact_key(&key, &value) {
            flags.redacted = true;
            Value::from(REDACTED)
        } else {
            clean_value(value, flags)
        };
        out.insert(key, value);
    }
    out
}

fn clean_value(value: Value, flags: &mut Flags) -> Value {
    match value {
        Value::Null | Value::Bool(_) => value,
        Value::Number(ref n) if n.is_i64() || n.is_u64() => value,
        Value::Number(n) => n
            .as_f64()
            .filter(|f| f.is_finite())
            .and_then(Number::from_f64)
            .map_or(Value::Null, Value::Number),
        // A value that holds a credential anywhere is withheld whole (crate::secrets).
        Value::String(s) => Value::String(clean_text(&s, MAX_VALUE_CHARS, Withhold::Value, flags)),
        Value::Array(_) | Value::Object(_) => Value::from(STRUCTURED),
    }
}

/// A W3C Trace Context id: `len` hex digits, not all zero. Upper case is accepted and lowered.
fn hex_id(s: &str, len: usize) -> Option<String> {
    (s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0'))
        .then(|| s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked() {
        assert!(valid_key("incident_id"));
        assert!(valid_key("exception.type"));
        assert!(!valid_key("Incident"));
        assert!(!valid_key("a..b"));
        assert!(!valid_key("1abc"));
        assert!(!valid_key("sentinel.log.truncated"));
        assert!(!valid_key(&"a".repeat(65)));
    }

    #[test]
    fn secret_content_and_label_keys_are_redacted() {
        let text = Value::from("x");
        for key in [
            // Secrets (review M4: stems, not only whole words).
            "password",
            "db.password",
            "api_key",
            "x_api_key",
            "auth_token",
            "session_id",
            "accesstoken",
            "authtoken",
            "refreshtoken",
            "sessionid",
            "pass_word",
            "pwd",
            "db_pass",
            "dbpass",
            "auth",
            "oauth_state",
            "jwt",
            "pg_dsn",
            "private_key",
            "client_secret",
            "set_cookie",
            "proxy_authorization",
            "input_tokens", // a string under a token key is redacted; a count is not (below)
            // Event content (review M6: per word).
            "command_line",
            "http.user_agent",
            "raw_event",
            "event.original",
            "request_body",
            "cmd",
            "commandline",
            "prompt",
            "url",
            "server.url",
            "payload_size",
            "query",
            "content_type",
            // Labels (review M6).
            "seed",
            "simulator.seed",
            "ground_truth",
            "label",
            "labels",
            "indicator",
            "scenario_id",
            "expected_verdict",
            "malicious",
            "planted_at",
        ] {
            assert!(redact_key(key, &text), "{key} kept");
        }
        for key in [
            "incident_id",
            "retry_in_ms",
            "reason",
            "dead_lettered",
            "trace_id",
            "epoch_id",
            "records",
            "severity_id",
            "record_count",
            "author",
            "authored_by",
            "checks_passed",
            "ids_needed",
            "group_assignments",
            "use_edge",
            "unexpected_eof",
            "curl_exit",
            "exception.type",
            "input.bytes",
            "code.filepath",
            "code.lineno",
            "thread.name",
            "server.address",
            "server.port",
            "reject_code",
            "violation_codes",
        ] {
            assert!(!redact_key(key, &text), "{key} redacted");
        }
        // Token counts (LLM usage) stay: a number under `tokens` cannot be a token.
        for key in ["input_tokens", "max_tokens"] {
            assert!(!redact_key(key, &Value::from(512)), "{key} redacted");
        }
        assert!(redact_key("access_tokens", &text));
    }

    /// Re-review L-4: label stems inside words, more seed and indicator names, keys whose last
    /// word is `key`, signatures, and content segments; and their look-alikes.
    #[test]
    fn key_material_seeds_indicators_and_content_segments_are_redacted() {
        let text = Value::from("x");
        for key in [
            "groundtruth",
            "randomseed",
            "random_seed",
            "random_state",
            "rng",
            "rng_state",
            "ioc",
            "iocs",
            "ioc_list",
            "encryption_key",
            "ssh_key",
            "master_key",
            "hmac_key",
            "key",
            "signature",
            "request_signature",
            "message",
            "msg",
            "text",
            "http_user_agent",
            "email.text",
        ] {
            assert!(redact_key(key, &text), "{key} kept");
        }
        for key in [
            "message_id",
            "msg_count",
            "text_len",
            "key_id",
            "keys_loaded",
            "routing_key",
            "partition_key",
            "sort_key",
            "cache_key",
            "idempotency_key",
            "background_task",
            "strong_count",
            "succeeded",
        ] {
            assert!(!redact_key(key, &text), "{key} redacted");
        }
    }

    fn value_after(s: &str) -> (Value, Flags) {
        let mut flags = Flags::default();
        let v = clean_value(Value::from(s), &mut flags);
        (v, flags)
    }

    #[test]
    fn secret_values_are_redacted() {
        // AWS's documented example access key id, assembled at run time: scripts/check_sensitive.py
        // (rightly) refuses any literal with the shape of a key in a tracked file.
        let aws_example = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let aws_in_text = format!("key={aws_example};");
        let openai_shape = format!("sk-{}", "a1".repeat(12));
        for v in [
            "Bearer abc",
            "eyJhbGciOi.eyJzdWIi.sig",
            aws_example.as_str(),
            aws_in_text.as_str(),
            "-----BEGIN CERTIFICATE-----",
            "ghp_x",
            // Review M5: unanchored, case-insensitive, after cleaning.
            "\u{200B}Bearer abc",
            "\u{1}bearer abc",
            "Bea\u{200B}rer abc",
            "Bearer\tabc",
            "Authorization: Bearer abc",
            "BASIC dXNlcjpwYXNzd29yZA==",
            "token=eyJhbGciOi.eyJzdWIi.sig",
            "\"eyJhbGciOi.eyJzdWIi.sig\"",
            "glpat-abcdef",
            "sk_live_abc",
            "rk_live_abc",
            "gho_abc",
            "ghu_abc",
            "ghs_abc",
            "github_pat_abc",
            "xoxb-1",
            "xoxr-1",
            openai_shape.as_str(),
            "x -----begin certificate-----",
            // Review M4: URL user info, whatever the key.
            "amqps://user:xxxx@mq.corp.example/sentinel",
            "connecting to https://svc:@siem.corp.example:9200 now",
        ] {
            let (got, flags) = value_after(v);
            assert_eq!(got, Value::from(REDACTED), "{v:?} kept");
            assert!(flags.redacted, "{v:?} not flagged");
        }
        for v in [
            "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
            "basic check passed",
            "Basically fine",
            "bearer",
            "task-123",
            "risk-abcdefghijklmnopqrstuvwxyz0123",
            "https://siem.corp.example:9200/path?x=1",
            "analyst@corp.example",
            "eyJ only",
            "dead_lettered",
        ] {
            let (got, flags) = value_after(v);
            assert_eq!(got, Value::from(v), "{v:?} redacted");
            assert!(!flags.redacted, "{v:?} flagged");
        }
    }

    #[test]
    fn credentials_in_the_body_are_redacted_in_place() {
        let mut flags = Flags::default();
        let body = clean_body(
            "auth Bearer abc.def from amqps://user:xxxx@mq.corp.example/s ok",
            &mut flags,
        );
        assert_eq!(body, "auth [redacted] from [redacted] ok");
        assert!(flags.redacted);
        // A credential that runs past the cut is still found, and the cut still applies.
        let mut flags = Flags::default();
        let long = format!(
            "{}Bearer {}",
            "a".repeat(MAX_BODY_CHARS - 3),
            "b".repeat(50)
        );
        let body = clean_body(&long, &mut flags);
        assert!(!body.contains("bbb"), "{body}");
        assert!(flags.redacted);
        assert_eq!(body.chars().count(), MAX_BODY_CHARS + 1);
        assert!(flags.truncated);
    }

    #[test]
    fn a_panic_while_normalising_becomes_a_content_free_error_line() {
        let resource = Resource::new("sentinel-test", "0.0.0").unwrap();
        let observed = DateTime::from_timestamp_nanos(1_796_342_400_000_000_000);
        let line = guarded(&resource, observed, || panic!("CONTENT-MARKER"));
        assert!(!line.contains("CONTENT-MARKER"), "{line}");
        let record: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(record["severity_text"], "ERROR");
        assert_eq!(record["timestamp"], "2026-12-04T00:00:00.000000Z");
        assert_eq!(record["attributes"][flag::PANICKED], true);
        // The ordinary path is unchanged.
        let ok = normalise_json_line(r#"{"message":"m"}"#, &resource, observed);
        assert!(ok.contains(r#""body":"m""#), "{ok}");
    }

    #[test]
    fn hex_ids() {
        assert_eq!(
            hex_id("4BF92F3577B34DA6A3CE929D0E0E4736", 32).as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(hex_id(&"0".repeat(32), 32), None);
        assert_eq!(hex_id("xyz", 3), None);
    }
}
