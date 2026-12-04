//! Helpers shared by the pipeline integration tests.

// Each test binary compiles this module and uses a subset of it.
#![allow(dead_code)]

use std::num::NonZeroUsize;

use sentinel_pipeline::{
    BackoffConfig, BatchConfig, ClassifyPolicy, CommitConfig, DeadLetterReason, InputRecord,
    PipelineConfig, RecordMeta, ShutdownConfig,
};

pub(crate) const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";

pub(crate) fn policy(max_record_bytes: usize) -> ClassifyPolicy {
    ClassifyPolicy::bus(CONTENT_TYPE, "raw.", max_record_bytes, 5)
}

/// Headers of a well-formed bus record.
pub(crate) fn bus_meta() -> RecordMeta {
    RecordMeta {
        routing_key: Some("raw.sysmon".to_owned()),
        udm_version: Some("2".to_owned()),
        content_type: Some(CONTENT_TYPE.to_owned()),
        delivery_count: None,
        redelivered: false,
    }
}

/// A small, fast configuration: short epochs, short timeouts, millisecond backoff.
pub(crate) fn fast_config(workers: usize, batch: usize) -> PipelineConfig {
    PipelineConfig {
        workers: NonZeroUsize::new(workers),
        batch: BatchConfig {
            max_records: NonZeroUsize::new(batch).unwrap(),
            max_wait_ms: 1,
        },
        commit: CommitConfig {
            interval_ms: 5,
            max_records: 64,
            queue_batches: NonZeroUsize::new(8).unwrap(),
            publish_timeout_ms: 50,
            source_commit_timeout_ms: 50,
        },
        retry: BackoffConfig {
            base_ms: 1,
            cap_ms: 5,
        },
        shutdown: ShutdownConfig { deadline_ms: 5_000 },
        ..PipelineConfig::default()
    }
}

/// What the test per-event function does with record `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    Output,
    NoHit,
    /// Rejected by `classify` (no `x-udm-version`).
    BadHeader,
    /// The function panics.
    Panic,
}

pub(crate) fn expect(offset: u64) -> Expect {
    if offset % 7 == 3 {
        Expect::BadHeader
    } else if offset % 11 == 5 {
        Expect::Panic
    } else if offset.is_multiple_of(5) {
        Expect::Output
    } else {
        Expect::NoHit
    }
}

/// Record `offset`: its body is the offset in decimal.
pub(crate) fn numbered(offset: u64) -> InputRecord {
    let mut meta = bus_meta();
    if expect(offset) == Expect::BadHeader {
        meta.udm_version = None;
    }
    InputRecord::new(offset.to_string().into_bytes()).with_meta(meta)
}

pub(crate) fn offset_of(record: &InputRecord) -> u64 {
    std::str::from_utf8(&record.body).unwrap().parse().unwrap()
}

/// Silence panics on pipeline worker threads: the panics these tests provoke there are expected
/// and caught. Panics anywhere else (a failing assertion) still print.
pub(crate) fn quiet_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let worker = std::thread::current()
                .name()
                .is_some_and(|n| n.starts_with("sentinel-worker-"));
            if !worker {
                default(info);
            }
        }));
    });
}

/// The per-event function for [`numbered`] records.
// The `EventFn` signature: other per-event functions return dead-letter reasons.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn by_offset(record: &InputRecord) -> Result<Option<u64>, DeadLetterReason> {
    let offset = offset_of(record);
    match expect(offset) {
        Expect::Output => Ok(Some(offset)),
        Expect::NoHit => Ok(None),
        Expect::BadHeader => unreachable!("classify rejects record {offset}"),
        Expect::Panic => panic!("test panic on record {offset}"),
    }
}
