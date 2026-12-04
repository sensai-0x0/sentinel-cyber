//! Plan 0007 P1 proving test (a): every input record is committed exactly once, and only after
//! the sink has confirmed its output or its dead letter. Also when publishes fail, confirms are
//! late, and source commits fail (ADR 0009 §2).

#![cfg(test)]

mod common;

use std::collections::BTreeMap;

use proptest::prelude::*;

use common::{Expect, by_offset, expect, fast_config, numbered, offset_of, policy, quiet_panics};
use sentinel_pipeline::{
    DeadLetterKind, MemorySink, MemorySource, Outcome, Pipeline, PipelineConfig, RunEnd, RunReport,
    ShutdownSignal, Ticker,
};

type Report = RunReport<MemorySource, MemorySink<u64>>;

/// Faults to inject.
#[derive(Debug, Clone, Default)]
struct Faults {
    sink_fail: Vec<u64>,
    sink_late: Vec<u64>,
    commit_fail: Vec<u64>,
}

async fn run(n: u64, config: PipelineConfig, faults: Faults) -> (Report, u64, u64) {
    quiet_panics();
    let ticker = Ticker::new();
    let late_by = std::time::Duration::from_millis(config.commit.publish_timeout_ms * 4);
    let source = MemorySource::generated(n, Box::new(numbered))
        .fail_commit_at(faults.commit_fail.iter().copied())
        .with_ticker(ticker.clone());
    let sink = MemorySink::new()
        .with_ticker(ticker)
        .fail_at(faults.sink_fail.iter().copied())
        .stall_at(faults.sink_late.iter().copied(), late_by);
    let pipeline = Pipeline::new(config, policy(1 << 20), by_offset).unwrap();
    let metrics = pipeline.metrics();
    let report = pipeline.run(source, sink, ShutdownSignal::never()).await;
    (report, metrics.publish_retries(), metrics.commit_retries())
}

/// The commit (index into `committed`) that covers `offset`: the first with `end > offset`.
fn covering_commit(committed: &[u64], offset: u64) -> usize {
    committed.partition_point(|end| *end <= offset)
}

/// Every record committed exactly once, after its output or dead letter was confirmed.
fn assert_protocol(report: &Report, n: u64, faults: &Faults) {
    assert_eq!(report.end, RunEnd::EndOfStream);
    let source = &report.source;
    let committed = source.committed();
    assert_eq!(source.committed_end(), n, "every record is committed");
    // Strictly increasing ends: each record lies in exactly one committed range.
    assert!(committed.windows(2).all(|w| w[0] < w[1]), "{committed:?}");
    // Every commit attempt either succeeded once or was an injected failure: no double commit
    // was ever attempted (`MemorySource` would refuse it, costing an extra attempt).
    let injected = faults
        .commit_fail
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|a| **a < source.commit_attempts())
        .count() as u64;
    assert_eq!(source.commit_attempts(), committed.len() as u64 + injected);

    let ticks = source.commit_ticks();
    // The earliest confirm tick per output offset (retries may confirm twice: upsert).
    let mut confirmed: BTreeMap<u64, u64> = BTreeMap::new();
    for c in report.sink.confirmed() {
        confirmed.entry(c.message).or_insert(c.tick);
    }
    let mut dead: BTreeMap<u64, (u64, DeadLetterKind)> = BTreeMap::new();
    for d in report.sink.dead_letters() {
        dead.entry(offset_of(&d.record)).or_insert((d.tick, d.kind));
    }

    for offset in 0..n {
        let commit_tick = ticks[covering_commit(committed, offset)];
        match expect(offset) {
            Expect::Output => {
                let tick = confirmed
                    .get(&offset)
                    .unwrap_or_else(|| panic!("no output {offset}"));
                assert!(
                    *tick < commit_tick,
                    "record {offset} committed before its confirm"
                );
            }
            Expect::NoHit => {
                assert!(!confirmed.contains_key(&offset) && !dead.contains_key(&offset));
            }
            Expect::BadHeader | Expect::Panic => {
                let (tick, kind) = dead
                    .get(&offset)
                    .unwrap_or_else(|| panic!("no DL {offset}"));
                assert!(
                    *tick < commit_tick,
                    "record {offset} committed before its dead letter"
                );
                let want = if expect(offset) == Expect::Panic {
                    DeadLetterKind::InternalError
                } else {
                    DeadLetterKind::UnsupportedVersion
                };
                assert_eq!(*kind, want, "record {offset}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_record_is_committed_once_after_confirm() {
    let faults = Faults::default();
    let (report, publish_retries, commit_retries) =
        run(2_000, fast_config(3, 16), faults.clone()).await;
    assert_protocol(&report, 2_000, &faults);
    assert_eq!((publish_retries, commit_retries), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_publishes_and_commits_are_retried_not_skipped() {
    let faults = Faults {
        sink_fail: vec![0, 1, 4, 9],
        sink_late: vec![],
        commit_fail: vec![0, 2, 3, 7],
    };
    let (report, publish_retries, commit_retries) =
        run(2_000, fast_config(2, 16), faults.clone()).await;
    assert_protocol(&report, 2_000, &faults);
    assert_eq!(publish_retries, 4);
    assert_eq!(commit_retries, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_confirm_times_out_and_the_epoch_waits() {
    let faults = Faults {
        sink_fail: vec![],
        sink_late: vec![0, 3],
        commit_fail: vec![],
    };
    let (report, publish_retries, _) = run(1_000, fast_config(2, 16), faults.clone()).await;
    assert_protocol(&report, 1_000, &faults);
    assert_eq!(publish_retries, 2);
    // The late attempts delivered without confirming; the retries delivered again (upsert).
    let confirmed = (report.sink.confirmed().len() + report.sink.dead_letters().len()) as u64;
    assert!(report.sink.delivered() > confirmed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outcomes_are_counted() {
    let n = 1_000;
    let config = fast_config(2, 32);
    quiet_panics();
    let pipeline = Pipeline::new(config, policy(1 << 20), by_offset).unwrap();
    let metrics = pipeline.metrics();
    let source = MemorySource::generated(n, Box::new(numbered));
    let report = pipeline
        .run(source, MemorySink::new(), ShutdownSignal::never())
        .await;
    assert_eq!(report.end, RunEnd::EndOfStream);
    let count = |want: Expect| (0..n).filter(|o| expect(*o) == want).count() as u64;
    assert_eq!(metrics.records(Outcome::Signal), count(Expect::Output));
    assert_eq!(metrics.records(Outcome::NoHit), count(Expect::NoHit));
    assert_eq!(
        metrics.dead_letters(DeadLetterKind::InternalError),
        count(Expect::Panic)
    );
    assert_eq!(
        metrics.dead_letters(DeadLetterKind::UnsupportedVersion),
        count(Expect::BadHeader)
    );
    assert_eq!(metrics.committed_records(), n);
    assert_eq!(metrics.uncommitted_records(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any pattern of failed and late publishes and failed commits, any worker count and batch
    /// size: still exactly once, still after confirm.
    #[test]
    fn exactly_once_under_any_fault_pattern(
        n in 1u64..600,
        workers in 1usize..5,
        batch in 1usize..40,
        sink_fail in proptest::collection::vec(0u64..30, 0..6),
        sink_late in proptest::collection::vec(0u64..30, 0..2),
        commit_fail in proptest::collection::vec(0u64..30, 0..6),
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let faults = Faults { sink_fail, sink_late, commit_fail };
        let mut config = fast_config(workers, batch);
        config.commit.publish_timeout_ms = 20;
        let (report, _, _) = rt.block_on(run(n, config, faults.clone()));
        assert_protocol(&report, n, &faults);
    }
}
