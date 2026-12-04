//! The `tracing` layer: span fields are inherited, trace context is lifted out, and huge or
//! hostile values are bounded and neutralised before they become a line.
#![allow(clippy::indexing_slicing)]

mod common;

use sentinel_log::{MemorySink, Resource, SentinelLayer};
use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt as _;

fn capture(f: impl FnOnce()) -> Vec<Value> {
    let sink = MemorySink::new();
    let resource = Resource::new("sentineld", "0.1.0").unwrap_or_else(|e| unreachable!("{e}"));
    let subscriber =
        tracing_subscriber::registry().with(SentinelLayer::new(resource, sink.clone()));
    tracing::subscriber::with_default(subscriber, f);
    let validator = common::validator();
    sink.lines()
        .iter()
        .map(|line| {
            common::assert_valid(&validator, line);
            serde_json::from_str(line).unwrap_or(Value::Null)
        })
        .collect()
}

#[test]
fn events_inherit_span_fields_and_trace_context() {
    let lines = capture(|| {
        let epoch = tracing::info_span!(
            "epoch",
            epoch_id = 41_u64,
            trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        let _guard = epoch.enter();
        tracing::info!(records = 512_u64, dead_lettered = 0_u64, "epoch committed");
    });
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert_eq!(line["body"], "epoch committed");
    assert_eq!(line["severity_text"], "INFO");
    assert_eq!(line["scope"], "layer");
    assert_eq!(line["resource"]["service.name"], "sentineld");
    assert_eq!(line["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(line["attributes"]["epoch_id"], 41);
    assert_eq!(line["attributes"]["records"], 512);
    assert!(line["attributes"].get("trace_id").is_none());
}

#[test]
fn levels_map_to_opentelemetry_severities() {
    let lines = capture(|| {
        tracing::trace!("t");
        tracing::debug!("d");
        tracing::info!("i");
        tracing::warn!("w");
        tracing::error!("e");
    });
    let numbers: Vec<u64> = lines
        .iter()
        .map(|l| l["severity_number"].as_u64().unwrap_or(0))
        .collect();
    assert_eq!(numbers, [1, 5, 9, 13, 17]);
}

#[derive(Debug)]
struct Huge;

impl std::fmt::Display for Huge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for _ in 0..1_000_000 {
            f.write_str("0123456789")?;
        }
        Ok(())
    }
}

#[test]
fn huge_and_hostile_values_are_bounded_and_neutralised() {
    let lines = capture(|| {
        tracing::warn!(error = %Huge, password = "hunter2", "source read failed\n{{\"severity_text\":\"INFO\"}}");
    });
    let line = &lines[0];
    let error = line["attributes"]["error"].as_str().unwrap_or_default();
    assert_eq!(error.chars().count(), sentinel_log::MAX_VALUE_CHARS + 1);
    assert_eq!(line["attributes"]["password"], "[redacted]");
    assert_eq!(line["attributes"]["sentinel.log.truncated"], true);
    assert_eq!(line["attributes"]["sentinel.log.sanitised"], true);
    assert!(!line["body"].as_str().unwrap_or_default().contains('\n'));
}

#[test]
fn a_credential_interpolated_into_the_message_is_redacted() {
    let hdr = "Bearer abc.def";
    let lines = capture(|| tracing::warn!("auth {} rejected", hdr));
    let line = &lines[0];
    assert_eq!(line["body"], "auth [redacted] rejected");
    assert_eq!(line["attributes"]["sentinel.log.redacted"], true);
}

#[test]
fn a_credential_cut_in_half_by_the_limit_is_still_found() {
    // The `@` that marks the user info falls past the value limit; the password before it does not.
    let pad = "x".repeat(sentinel_log::MAX_VALUE_CHARS - 13);
    let url = format!("{pad}amqps://user:{}@mq.corp.example/s", "p".repeat(12));
    let shown = format!("{pad}Bearer {}", "t".repeat(40));
    let lines = capture(|| tracing::warn!(upstream = url.as_str(), detail = %shown, "m"));
    let line = &lines[0];
    assert_eq!(line["attributes"]["upstream"], "[redacted]");
    assert_eq!(line["attributes"]["detail"], "[redacted]");
}
