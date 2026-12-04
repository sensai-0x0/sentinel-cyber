//! Security review of plan 0007 P1, H2 (4): a dead letter the sink can never publish (its
//! reason header does not fit, say) is a permanent, per-item failure. It is republished once under
//! the last-resort `unpublishable` kind with fixed minimal headers, so one item cannot block every
//! later epoch. If even that cannot be published, the run stops with a fault instead of retrying
//! forever, and nothing from that epoch on is committed (the broker redelivers it).

#![cfg(test)]

mod common;

use std::time::Duration;

use common::{bus_meta, fast_config, policy};
use sentinel_pipeline::{
    DeadLetter, DeadLetterKind, DeadLetterReason, InputRecord, MemorySink, MemorySource, Pipeline,
    PipelineFault, RunEnd, ShutdownSignal, Sink, SinkError, SinkHealth, Stage,
};

/// A record per body; `bad` ones lack `x-udm-version`, so they are dead-lettered with the reason
/// `unsupported_version: x-udm-version header is missing` (52 bytes).
fn records(n: u64, bad: &[u64]) -> Vec<InputRecord> {
    (0..n)
        .map(|i| {
            let mut meta = bus_meta();
            if bad.contains(&i) {
                meta.udm_version = None;
            }
            InputRecord::new(i.to_string().into_bytes()).with_meta(meta)
        })
        .collect()
}

// The `EventFn` signature: other per-event functions return dead-letter reasons.
#[allow(clippy::unnecessary_wraps)]
fn echo(record: &InputRecord) -> Result<Option<u64>, DeadLetterReason> {
    Ok(Some(
        std::str::from_utf8(&record.body).unwrap().parse().unwrap(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpublishable_dead_letter_falls_back_and_later_epochs_commit() {
    let n = 200;
    // Reasons over 40 bytes do not fit; "unpublishable: unsupported_version" (34) does.
    let sink = MemorySink::new().with_max_reason_bytes(40);
    let pipeline = Pipeline::new(fast_config(2, 8), policy(1 << 20), echo).unwrap();
    let metrics = pipeline.metrics();
    let run = pipeline.run(
        MemorySource::from_records(records(n, &[3, 150])),
        sink,
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("one unpublishable dead letter must not stall the stream");
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    let dead = report.sink.dead_letters();
    assert_eq!(dead.len(), 2);
    for d in dead {
        assert_eq!(d.kind, DeadLetterKind::Unpublishable);
        assert_eq!(d.stage, Stage::Classify, "the original stage is kept");
        assert_eq!(d.reason, "unpublishable: unsupported_version");
        // The original body still goes to the DLX, so the record can be inspected.
        let offset: u64 = std::str::from_utf8(&d.record.body)
            .unwrap()
            .parse()
            .unwrap();
        assert!([3, 150].contains(&offset));
    }
    assert_eq!(report.sink.confirmed().len() as u64, n - 2);
    assert_eq!(metrics.unpublishable(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpublishable_fallback_stops_the_run_with_a_fault() {
    let n = 200;
    // Not even the fallback fits.
    let sink = MemorySink::new().with_max_reason_bytes(5);
    let pipeline = Pipeline::new(fast_config(2, 8), policy(1 << 20), echo).unwrap();
    let run = pipeline.run(
        MemorySource::from_records(records(n, &[150])),
        sink,
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a permanent failure must not be retried forever");
    assert_eq!(report.end, RunEnd::Fault(PipelineFault::Unpublishable));
    // Records before the bad one's epoch committed; the bad one and everything after did not.
    let end = report.source.committed_end();
    assert!(end <= 150, "committed through {end}");
    let unexpected = report.sink.dead_letters();
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

/// A sink that can never publish one message.
struct RefusesMessage(u64);

impl Sink for RefusesMessage {
    type Message = u64;

    fn publish_dead_letters(
        &mut self,
        _: &[DeadLetter],
    ) -> impl Future<Output = Result<(), SinkError>> + Send {
        std::future::ready(Ok(()))
    }

    fn publish(&mut self, messages: &[u64]) -> impl Future<Output = Result<(), SinkError>> + Send {
        std::future::ready(match messages.iter().position(|m| *m == self.0) {
            Some(index) => Err(SinkError::Unpublishable { index }),
            None => Ok(()),
        })
    }

    fn health(&self) -> SinkHealth {
        SinkHealth::Connected
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpublishable_message_stops_the_run_with_a_fault() {
    // A message has no dead-letter fallback (it may be a Critical): stop loudly, commit nothing
    // from its epoch on, and let the broker redeliver.
    let pipeline = Pipeline::new(fast_config(2, 8), policy(1 << 20), echo).unwrap();
    let run = pipeline.run(
        MemorySource::from_records(records(100, &[])),
        RefusesMessage(60),
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a permanent failure must not be retried forever");
    assert_eq!(report.end, RunEnd::Fault(PipelineFault::Unpublishable));
    assert!(report.source.committed_end() <= 60);
}

#[test]
fn permanence_is_part_of_the_error() {
    assert!(SinkError::Unpublishable { index: 0 }.is_permanent());
    assert!(!SinkError::Nacked.is_permanent());
    assert!(!SinkError::Disconnected.is_permanent());
    assert!(!SinkError::Rejected { attempt: 0 }.is_permanent());
}
