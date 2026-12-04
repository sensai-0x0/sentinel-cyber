//! Security re-review of plan 0007 P1, L-a: a worker thread that dies left its watchdog slot
//! set, so the watchdog treated its lost batch as in progress for ever (and blamed a record), and
//! after the abort the dead thread was never counted. Now the slot is cleared however the worker
//! ends, the watchdog reports the merge waiting for the lost batch, and the run ends with
//! `WorkerPanicked`.
//!
//! The death is injected with a panic payload whose `Drop` panics: the per-record guard catches
//! the first panic, the per-batch guard catches the one raised while dropping that payload, and
//! dropping the second payload panics outside both.

#![cfg(test)]

mod common;

use std::time::{Duration, Instant};

use common::{bus_meta, fast_config, policy, quiet_panics};
use sentinel_pipeline::{
    DeadLetterReason, InputRecord, MemorySink, MemorySource, Pipeline, PipelineFault, RunEnd,
    ShutdownSignal,
};

/// The record whose panic kills its worker.
const KILL_AT: u64 = 50;

/// A panic payload that panics again, with one fewer level, when dropped.
struct Bomb(u32);

impl Drop for Bomb {
    fn drop(&mut self) {
        if self.0 > 0 {
            std::panic::panic_any(Bomb(self.0 - 1));
        }
    }
}

fn record(offset: u64) -> InputRecord {
    InputRecord::new(offset.to_string().into_bytes()).with_meta(bus_meta())
}

// The `EventFn` signature: other per-event functions return dead-letter reasons.
#[allow(clippy::unnecessary_wraps)]
fn kills(record: &InputRecord) -> Result<Option<u64>, DeadLetterReason> {
    let offset: u64 = std::str::from_utf8(&record.body).unwrap().parse().unwrap();
    if offset == KILL_AT {
        std::panic::panic_any(Bomb(2));
    }
    Ok(Some(offset))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_worker_is_reported_not_mistaken_for_a_slow_one() {
    quiet_panics();
    let mut config = fast_config(2, 8);
    config.watchdog.record_budget_ms = 200;
    config.shutdown.deadline_ms = 300;
    let pipeline = Pipeline::new(config, policy(1 << 20), kills).unwrap();
    let started = Instant::now();
    let run = pipeline.run(
        MemorySource::generated(400, Box::new(record)),
        MemorySink::new(),
        ShutdownSignal::never(),
    );
    let report = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("a dead worker must not stall the pipeline for ever");
    assert_eq!(
        report.end,
        RunEnd::Fault(PipelineFault::WorkerPanicked { count: 1 })
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    // Nothing from the lost batch (records 48..56) on was committed: it is redelivered.
    let end = report.source.committed_end();
    assert!(end <= KILL_AT - KILL_AT % 8, "committed through {end}");
}
