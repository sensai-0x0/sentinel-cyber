//! A `tracing-subscriber` layer that turns every `tracing` event into one normalised JSON line.
//!
//! Span fields are inherited by the events inside the span (outermost first, the event's own fields
//! last), so an `epoch` span's `epoch_id` appears on every line logged during that epoch. A
//! `trace_id` or `span_id` field becomes the record's W3C trace context instead of an attribute.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Utc};
use serde_json::{Map, Number, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::normalise::{
    MAX_BODY_CHARS, MAX_VALUE_CHARS, RawLog, SECRET_SCAN_SLACK, flag, normalise,
};
use crate::panic::take_pending_suppressed;
use crate::record::Resource;

/// Where finished lines go. Each call is one complete line without its newline.
pub trait LineSink: Send + Sync + 'static {
    fn write_line(&self, line: &str);
}

/// Standard error, one `write_all` per line so concurrent lines never interleave. The default:
/// container runtimes collect stderr, and stdout stays free for program output.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stderr;

impl LineSink for Stderr {
    fn write_line(&self, line: &str) {
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        // A logger cannot report its own write failure anywhere useful; dropping it is the only
        // choice that never takes the service down.
        let _ = std::io::stderr().lock().write_all(&buf);
    }
}

/// Collects lines in memory, for tests.
#[derive(Debug, Clone, Default)]
pub struct MemorySink(Arc<Mutex<Vec<String>>>);

impl MemorySink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every line written so far.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl LineSink for MemorySink {
    fn write_line(&self, line: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line.to_owned());
    }
}

/// The layer. Add it to a `tracing_subscriber::registry()`, or call [`crate::init`].
#[derive(Debug)]
pub struct SentinelLayer<S = Stderr> {
    resource: Resource,
    sink: S,
}

impl<S: LineSink> SentinelLayer<S> {
    #[must_use]
    pub fn new(resource: Resource, sink: S) -> Self {
        Self { resource, sink }
    }
}

/// The fields a span carries, kept in the span's extensions.
#[derive(Debug, Default)]
struct SpanFields(Map<String, Value>);

impl<Sub, S> Layer<Sub> for SentinelLayer<S>
where
    Sub: Subscriber + for<'a> LookupSpan<'a>,
    S: LineSink,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, Sub>) {
        let Some(span) = ctx.span(id) else { return };
        let mut fields = FieldVisitor::default();
        attrs.record(&mut fields);
        span.extensions_mut().insert(SpanFields(fields.fields));
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, Sub>) {
        let Some(span) = ctx.span(id) else { return };
        let mut fields = FieldVisitor::default();
        values.record(&mut fields);
        let mut ext = span.extensions_mut();
        if let Some(existing) = ext.get_mut::<SpanFields>() {
            existing.0.extend(fields.fields);
        } else {
            ext.insert(SpanFields(fields.fields));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, Sub>) {
        let observed: DateTime<Utc> = std::time::SystemTime::now().into();
        let mut attributes = Map::new();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(fields) = span.extensions().get::<SpanFields>() {
                    attributes.extend(fields.0.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
            }
        }
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        attributes.extend(visitor.fields);

        let trace_id = take_string(&mut attributes, "trace_id");
        let span_id = take_string(&mut attributes, "span_id");
        let meta = event.metadata();
        let raw = RawLog {
            time: Some(Value::from(observed.timestamp_nanos_opt().unwrap_or(0))),
            level: Some(Value::from(level_name(*meta.level()))),
            message: visitor.message.unwrap_or_default(),
            scope: meta.target().to_owned(),
            attributes,
            trace_id,
            span_id,
            dropped_attributes: 0,
            truncated: false,
        };
        let mut record = normalise(raw, &self.resource, observed);
        // Panics the hook suppressed since the last line ride on this one (crate::panic).
        let suppressed = take_pending_suppressed();
        if suppressed > 0 {
            record
                .attributes
                .insert(flag::SUPPRESSED_PANICS.to_owned(), Value::from(suppressed));
        }
        self.sink.write_line(&record.to_json_line());
    }
}

fn take_string(fields: &mut Map<String, Value>, key: &str) -> Option<String> {
    match fields.remove(key) {
        Some(Value::String(s)) => Some(s),
        Some(_) => Some(String::new()), // present but not text: invalid, flagged by the normaliser
        None => None,
    }
}

const fn level_name(level: Level) -> &'static str {
    match level {
        Level::TRACE => "trace",
        Level::DEBUG => "debug",
        Level::INFO => "info",
        Level::WARN => "warn",
        Level::ERROR => "error",
    }
}

/// Records each field as a JSON scalar. `Debug` and `Display` values are formatted into a
/// bounded buffer, so a huge value costs at most a few KiB before the normaliser cuts it.
#[derive(Debug, Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: Map<String, Value>,
}

impl FieldVisitor {
    fn put(&mut self, field: &Field, value: Value) {
        if field.name() == "message" {
            self.message = Some(match value {
                Value::String(s) => s,
                other => other.to_string(),
            });
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }
}

impl Visit for FieldVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(
            field,
            Number::from_f64(value).map_or(Value::Null, Value::Number),
        );
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::from(value));
    }
    fn record_i128(&mut self, field: &Field, value: i128) {
        self.put(
            field,
            i64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::from),
        );
    }
    fn record_u128(&mut self, field: &Field, value: u128) {
        self.put(
            field,
            u64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::from),
        );
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::Bool(value));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        let keep = kept_chars(field);
        let cut: String = value.chars().take(keep).collect();
        self.put(field, Value::String(cut));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let keep = kept_chars(field);
        let mut buf = Bounded::new(keep * 4);
        let _ = write!(buf, "{value:?}");
        self.put(field, Value::String(buf.into_string(keep)));
    }
}

/// How much of a field to keep before the normaliser: its limit plus [`SECRET_SCAN_SLACK`], so the
/// normaliser sees (and flags) the cut and finds a credential that the cut would halve.
fn kept_chars(field: &Field) -> usize {
    let max = if field.name() == "message" {
        MAX_BODY_CHARS
    } else {
        MAX_VALUE_CHARS
    };
    max + SECRET_SCAN_SLACK
}

/// A `fmt::Write` that keeps at most `cap` bytes and then refuses more, which stops formatting.
struct Bounded {
    buf: String,
    cap: usize,
}

impl Bounded {
    fn new(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap.min(1024)),
            cap,
        }
    }

    fn into_string(self, max_chars: usize) -> String {
        self.buf.chars().take(max_chars).collect()
    }
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.cap.saturating_sub(self.buf.len());
        if s.len() <= room {
            self.buf.push_str(s);
            return Ok(());
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.buf.push_str(s.get(..end).unwrap_or_default());
        Err(fmt::Error)
    }
}
