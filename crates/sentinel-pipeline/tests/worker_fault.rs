//! Security review of plan 0007 P1, L1: a panic in a worker *outside* the per-record
//! `catch_unwind` (here, a log subscriber that panics on the worker's per-record log line) used to
//! kill the worker thread with its batch, so the in-order merge waited for that sequence number
//! forever and nothing more was committed. Now the batch still comes out, with every record
//! dead-lettered as `internal_error`, and the run carries on.
//!
//! One test per binary: it installs a global subscriber.

#![cfg(test)]

mod common;

use std::fmt;
use std::time::Duration;

use common::{Expect, by_offset, expect, fast_config, numbered, offset_of, policy, quiet_panics};
use sentinel_pipeline::{
    DeadLetterKind, MemorySink, MemorySource, Pipeline, RunEnd, ShutdownSignal,
};

/// Panics when a worker thread logs a dead-lettered record; ignores everything else.
struct PanicsOnWorkerDeadLetterLog;

struct Message(Option<String>);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

impl tracing::Subscriber for PanicsOnWorkerDeadLetterLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let on_worker = std::thread::current()
            .name()
            .is_some_and(|n| n.starts_with("sentinel-worker-"));
        let mut message = Message(None);
        event.record(&mut message);
        if on_worker
            && message
                .0
                .is_some_and(|m| m.contains("record dead-lettered"))
        {
            panic!("log subscriber fault");
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_outside_the_record_guard_dead_letters_the_batch_and_the_run_continues() {
    quiet_panics();
    tracing::subscriber::set_global_default(PanicsOnWorkerDeadLetterLog).unwrap();
    let n = 300;
    let pipeline = Pipeline::new(fast_config(2, 8), policy(1 << 20), by_offset).unwrap();
    let run = pipeline.run(
        MemorySource::generated(n, Box::new(numbered)),
        MemorySink::new(),
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a lost batch must not stall the merge");
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);

    // Every record has exactly one outcome.
    let mut seen = vec![0u32; usize::try_from(n).unwrap()];
    for c in report.sink.confirmed() {
        seen[usize::try_from(c.message).unwrap()] += 1;
    }
    let mut internal = 0;
    for d in report.sink.dead_letters() {
        seen[usize::try_from(offset_of(&d.record)).unwrap()] += 1;
        if d.kind == DeadLetterKind::InternalError {
            internal += 1;
        }
    }
    assert!(seen.iter().all(|s| *s == 1), "{seen:?}");
    // Every batch holding a dead letter tripped the fault, so its outputs became
    // `internal_error` too: more of them than the records that panic on their own.
    let panics = (0..n).filter(|o| expect(*o) == Expect::Panic).count();
    assert!(
        internal > panics,
        "{internal} internal errors, {panics} panics"
    );
}
