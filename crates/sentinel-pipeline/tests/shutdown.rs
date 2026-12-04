//! Graceful shutdown (plan 0007 §6.3): in-flight batches drain and their epoch commits; past
//! the deadline, nothing more is committed and the records are left for redelivery.

#![cfg(test)]

mod common;

use std::time::Duration;

use common::{by_offset, fast_config, numbered, policy, quiet_panics};
use sentinel_pipeline::{
    MemorySink, MemorySource, NotReady, Pipeline, ReadinessConfig, RunEnd, ShutdownSignal,
    shutdown_channel,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_in_flight_batches_and_commits_them() {
    quiet_panics();
    // A source that would never end on its own, and a sink slow enough to keep work in flight.
    let source = MemorySource::generated(u64::MAX, Box::new(numbered));
    let sink = MemorySink::new().with_delay(Duration::from_millis(2));
    let pipeline = Pipeline::new(fast_config(3, 16), policy(1 << 20), by_offset).unwrap();
    let metrics = pipeline.metrics();
    let health = pipeline.health();
    let (trigger, signal) = shutdown_channel();
    let run = tokio::spawn(pipeline.run(source, sink, signal));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        metrics.uncommitted_records() > 0,
        "work must be in flight at shutdown"
    );
    trigger.shutdown();
    let report = run.await.unwrap();

    assert_eq!(report.end, RunEnd::Drained);
    let source = &report.source;
    assert!(source.emitted() > 0);
    // Everything read was processed, published and committed; nothing was left behind.
    assert_eq!(source.committed_end(), source.emitted());
    assert_eq!(metrics.uncommitted_records(), 0);
    assert!(
        health
            .not_ready(tokio::time::Instant::now(), &ReadinessConfig::default())
            .contains(&NotReady::ShuttingDown)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn past_the_deadline_nothing_more_is_committed() {
    quiet_panics();
    let source = MemorySource::generated(10_000, Box::new(numbered));
    // Every publish stalls far past its timeout, so no epoch can ever commit.
    let sink = MemorySink::new().with_delay(Duration::from_hours(1));
    let mut config = fast_config(2, 16);
    config.shutdown.deadline_ms = 100;
    let pipeline = Pipeline::new(config, policy(1 << 20), by_offset).unwrap();
    let metrics = pipeline.metrics();
    let (trigger, signal) = shutdown_channel();
    let run = tokio::spawn(pipeline.run(source, sink, signal));
    tokio::time::sleep(Duration::from_millis(50)).await;
    trigger.shutdown();
    let report = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the deadline must stop the run")
        .unwrap();

    assert!(
        matches!(report.end, RunEnd::DeadlineExceeded { uncommitted_records } if uncommitted_records > 0),
        "{:?}",
        report.end
    );
    assert!(
        report.source.committed().is_empty(),
        "no ack without a confirm"
    );
    let unexpected = report.sink.confirmed();
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
    assert!(metrics.publish_retries() > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_worker_does_not_defeat_the_deadline() {
    // Record 0 never finishes: a hang, which `catch_unwind` cannot turn into a dead letter.
    let hang = |r: &sentinel_pipeline::InputRecord| -> Result<Option<u64>, _> {
        let offset = common::offset_of(r);
        if offset == 0 {
            loop {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(Some(offset))
    };
    let source = MemorySource::generated(1_000, Box::new(numbered_ok));
    let mut config = fast_config(2, 16);
    config.shutdown.deadline_ms = 100;
    let pipeline = Pipeline::new(config, policy(1 << 20), hang).unwrap();
    let (trigger, signal) = shutdown_channel();
    let run = tokio::spawn(pipeline.run(source, MemorySink::new(), signal));
    tokio::time::sleep(Duration::from_millis(50)).await;
    trigger.shutdown();
    let report = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the deadline must stop the run")
        .unwrap();
    assert!(
        matches!(report.end, RunEnd::DeadlineExceeded { .. }),
        "{:?}",
        report.end
    );
    // Batch 0 never completed, so the merge never released anything: nothing was committed.
    let unexpected = report.source.committed();
    assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
}

/// A numbered record with good headers.
fn numbered_ok(offset: u64) -> sentinel_pipeline::InputRecord {
    sentinel_pipeline::InputRecord::new(offset.to_string().into_bytes())
        .with_meta(common::bus_meta())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_of_stream_commits_everything() {
    quiet_panics();
    let source = MemorySource::generated(777, Box::new(numbered));
    let pipeline = Pipeline::new(fast_config(4, 10), policy(1 << 20), by_offset).unwrap();
    let report = pipeline
        .run(source, MemorySink::new(), ShutdownSignal::never())
        .await;
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), 777);
}
