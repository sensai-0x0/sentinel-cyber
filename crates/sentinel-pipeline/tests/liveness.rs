//! Security review of plan 0007 P1, H1: a hung record used to stall everything. The in-order
//! merge could not release later batches, the in-flight window filled, nothing committed, and
//! nothing fired shutdown. Now a watchdog sees the record over its budget, drains what can be
//! committed, and ends the run with a distinct, content-free `RunEnd::Stalled`.

#![cfg(test)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{bus_meta, fast_config, policy};
use sentinel_pipeline::{
    DeadLetterReason, InputRecord, MemorySink, MemorySource, Pipeline, ReadinessConfig, RunEnd,
    ShutdownSignal, Stall,
};

/// The record that hangs.
const HANG_AT: u64 = 1_000;
/// Lets the hung worker thread go once the test has its answer.
static RELEASE: AtomicBool = AtomicBool::new(false);

fn record(offset: u64) -> InputRecord {
    InputRecord::new(offset.to_string().into_bytes()).with_meta(bus_meta())
}

/// Hangs (until released) on record [`HANG_AT`], like a pathological input in a normaliser.
// The `EventFn` signature: other per-event functions return dead-letter reasons.
#[allow(clippy::unnecessary_wraps)]
fn hangs(record: &InputRecord) -> Result<Option<u64>, DeadLetterReason> {
    let offset: u64 = std::str::from_utf8(&record.body).unwrap().parse().unwrap();
    if offset == HANG_AT {
        while !RELEASE.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Ok(Some(offset))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_record_trips_the_watchdog_and_the_run_ends_stalled() {
    let mut config = fast_config(2, 8);
    config.watchdog.record_budget_ms = 200;
    config.shutdown.deadline_ms = 500;
    let pipeline = Pipeline::new(config, policy(1 << 20), hangs).unwrap();
    let health = pipeline.health();
    let started = Instant::now();
    let run = pipeline.run(
        MemorySource::generated(5_000, Box::new(record)),
        MemorySink::new(),
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a hung record must not stall the pipeline for ever");
    RELEASE.store(true, Ordering::Relaxed);

    let RunEnd::Stalled(stall) = report.end else {
        panic!("expected a stall, got {:?}", report.end);
    };
    let Stall::Record { worker, elapsed_ms } = stall else {
        panic!("expected a record stall, got {stall:?}");
    };
    assert!(worker < 2);
    assert!(elapsed_ms >= 200, "{elapsed_ms}");
    // The budget plus the drain deadline, with room for a slow machine.
    assert!(started.elapsed() < Duration::from_secs(10));
    // Everything before the hung record's batch committed during the drain; it and everything
    // after it did not, so the source redelivers them.
    let end = report.source.committed_end();
    assert!(end > 0, "nothing committed before the hang");
    assert!(end <= HANG_AT, "committed through {end}");
    assert!(
        !health
            .not_ready(tokio::time::Instant::now(), &ReadinessConfig::default())
            .is_empty(),
        "expected a non-empty value"
    );
}
