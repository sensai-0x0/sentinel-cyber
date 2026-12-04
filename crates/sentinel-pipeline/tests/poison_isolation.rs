//! Plan 0007 §5.3, required by the security review of P1 (H1 (1)): a suspect record (its last
//! delivery before the broker dead-letters it) is isolated. Everything before it is committed
//! first; it is then processed alone, in its own epoch, and committed at once; only then does
//! anything after it go to the workers. So a record that crashes or hangs the process cannot
//! push a whole epoch of innocent records toward the broker's delivery limit.

#![cfg(test)]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{CONTENT_TYPE, bus_meta, fast_config, policy, quiet_panics};
use sentinel_pipeline::{
    ClassifyPolicy, DeadLetterKind, DeadLetterReason, InputRecord, MemorySink, MemorySource,
    Pipeline, RunEnd, ShutdownSignal,
};

/// What the per-event function saw.
#[derive(Debug, Default)]
struct Seen {
    active: AtomicUsize,
    /// A record ran alongside a suspect, or after one before it was done.
    overlap: AtomicBool,
    suspects_done: Mutex<BTreeSet<u64>>,
}

fn record(offset: u64, suspects: &BTreeSet<u64>) -> InputRecord {
    let mut meta = bus_meta();
    if suspects.contains(&offset) {
        // The delivery limit in `policy` is 5: delivery 4 is the last one.
        meta.delivery_count = Some(4);
        meta.redelivered = true;
    }
    InputRecord::new(offset.to_string().into_bytes()).with_meta(meta)
}

/// Run `n` records with `suspects`; suspects in `panics` panic. Returns the report and `Seen`.
async fn run(
    n: u64,
    suspects: &[u64],
    panics: &[u64],
) -> (
    sentinel_pipeline::RunReport<MemorySource, MemorySink<u64>>,
    Arc<Seen>,
) {
    quiet_panics();
    let suspects: BTreeSet<u64> = suspects.iter().copied().collect();
    let panics: BTreeSet<u64> = panics.iter().copied().collect();
    let seen = Arc::new(Seen::default());
    let f = {
        let seen = Arc::clone(&seen);
        let suspects = suspects.clone();
        move |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
            let offset: u64 = std::str::from_utf8(&r.body).unwrap().parse().unwrap();
            let others = seen.active.fetch_add(1, Ordering::SeqCst);
            let is_suspect = suspects.contains(&offset);
            // Alone: nothing else runs while a suspect does, and nothing after a suspect runs
            // before it is done.
            let pending_suspect_before = suspects
                .range(..offset)
                .any(|s| !seen.suspects_done.lock().unwrap().contains(s));
            if (is_suspect && others > 0) || pending_suspect_before {
                seen.overlap.store(true, Ordering::SeqCst);
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
            let done = |seen: &Seen| {
                if is_suspect {
                    seen.suspects_done.lock().unwrap().insert(offset);
                }
                seen.active.fetch_sub(1, Ordering::SeqCst);
            };
            if panics.contains(&offset) {
                done(&seen);
                panic!("poison record");
            }
            done(&seen);
            Ok(Some(offset))
        }
    };
    let pipeline = Pipeline::new(fast_config(3, 8), policy(1 << 20), f).unwrap();
    let source = MemorySource::from_records((0..n).map(|i| record(i, &suspects)).collect());
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        pipeline.run(source, MemorySink::new(), ShutdownSignal::never()),
    )
    .await
    .expect("isolation must not deadlock");
    (report, seen)
}

/// Each suspect `s` has a commit ending at `s` (everything before it) and one at `s + 1`
/// (itself alone).
fn assert_isolated(committed: &[u64], suspects: &[u64]) {
    for s in suspects {
        assert!(
            committed.contains(s),
            "no commit ends right before suspect {s}: {committed:?}"
        );
        assert!(
            committed.contains(&(s + 1)),
            "suspect {s} not committed alone: {committed:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspect_record_is_committed_alone_between_its_neighbours() {
    // 37 is mid-batch, 40 starts a batch, 44 and 45 are adjacent, 199 ends the stream.
    let suspects = [37, 40, 44, 45, 199];
    let (report, seen) = run(200, &suspects, &[]).await;
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), 200);
    assert_isolated(report.source.committed(), &suspects);
    assert!(
        !seen.overlap.load(Ordering::SeqCst),
        "a suspect ran alongside other work"
    );
    // A suspect that succeeds continues normally.
    assert_eq!(report.sink.confirmed().len(), 200);
    let unexpected = report.sink.dead_letters();
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspect_that_fails_is_poison_and_nothing_else_is_harmed() {
    let suspects = [21, 90];
    let (report, seen) = run(120, &suspects, &[21]).await;
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), 120);
    assert_isolated(report.source.committed(), &suspects);
    assert!(!seen.overlap.load(Ordering::SeqCst));
    let dead = report.sink.dead_letters();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].kind, DeadLetterKind::Poison);
    assert_eq!(dead[0].record.body, b"21");
    assert_eq!(report.sink.confirmed().len(), 119);
}

/// Security re-review M-c: a publisher can forge `x-delivery-count`. On a first delivery (the
/// broker's `redelivered` flag unset) the count is not trusted, so a stream of forged counts is
/// not isolated record by record (which serialised it: one commit per record).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_delivery_count_on_a_first_delivery_is_not_isolated() {
    let n = 400;
    let records = (0..n)
        .map(|i: u64| {
            let mut meta = bus_meta();
            meta.delivery_count = Some(4);
            meta.redelivered = false;
            InputRecord::new(i.to_string().into_bytes()).with_meta(meta)
        })
        .collect();
    let f = |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
        Ok(Some(std::str::from_utf8(&r.body).unwrap().parse().unwrap()))
    };
    let pipeline = Pipeline::new(fast_config(3, 8), policy(1 << 20), f).unwrap();
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        pipeline.run(
            MemorySource::from_records(records),
            MemorySink::new(),
            ShutdownSignal::never(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    let commits = report.source.committed().len();
    assert!(
        commits < 100,
        "{commits} commits for {n} records: forged counts were isolated"
    );
}

/// Security re-review M-c: with a delivery limit below 2 every delivery, the first included, is
/// the last one, so every record would be isolated. The pipeline refuses such a policy.
#[test]
fn a_delivery_limit_below_two_is_refused() {
    let f = |_: &InputRecord| -> Result<Option<u64>, DeadLetterReason> { Ok(None) };
    for limit in [0, 1] {
        let policy = ClassifyPolicy::bus(CONTENT_TYPE, "raw.", 1 << 20, limit);
        let error = Pipeline::new(fast_config(1, 8), policy, f)
            .err()
            .unwrap_or_else(|| panic!("delivery limit {limit} accepted"));
        assert!(error.to_string().contains("delivery_limit"), "{error}");
    }
    let policy = ClassifyPolicy::bus(CONTENT_TYPE, "raw.", 1 << 20, 2);
    assert!(Pipeline::new(fast_config(1, 8), policy, f).is_ok());
}

/// Security re-review M-b: a suspect at the start of a source batch cannot mark the segment
/// before it (in the previous batch, already dispatched) to close its epoch, so the source
/// waited for that epoch's timer: with a 1 s interval, one second per suspect. Waiting for quiet
/// now asks the commit controller to close the open epoch at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspect_at_a_batch_start_does_not_wait_for_the_epoch_timer() {
    let n = 64;
    // Batches of 8: every suspect starts one.
    let suspects: Vec<u64> = (1..8).map(|k| k * 8).collect();
    let set: BTreeSet<u64> = suspects.iter().copied().collect();
    let mut config = fast_config(2, 8);
    config.commit.interval_ms = 1_000;
    config.commit.max_records = 1_000_000;
    let f = |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
        Ok(Some(std::str::from_utf8(&r.body).unwrap().parse().unwrap()))
    };
    let pipeline = Pipeline::new(config, policy(1 << 20), f).unwrap();
    let source = MemorySource::from_records((0..n).map(|i| record(i, &set)).collect());
    let started = std::time::Instant::now();
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        pipeline.run(source, MemorySink::new(), ShutdownSignal::never()),
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    assert_isolated(report.source.committed(), &suspects);
    // Seven suspects took seven epoch intervals (7 s) before; well under one interval now.
    assert!(
        elapsed < std::time::Duration::from_millis(700),
        "{} ms for {n} records",
        elapsed.as_millis()
    );
}
