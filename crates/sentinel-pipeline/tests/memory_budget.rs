//! Security review of plan 0007 P1, M2: memory was bounded by record count, not bytes, so large
//! records (up to `max_record_bytes` each) multiplied the bound by up to 4 MiB. A byte budget
//! (`inflight.max_bytes`), taken at dispatch and given back when the epoch commits, now bounds the
//! bytes the pipeline holds.

#![cfg(test)]

mod common;

use std::time::Duration;

use common::{bus_meta, fast_config, policy};
use sentinel_pipeline::{
    ConfigError, DeadLetterReason, InputRecord, MemorySink, MemorySource, Pipeline, RunEnd,
    ShutdownSignal,
};

const RECORD_BYTES: usize = 64 * 1024;
const BUDGET: u64 = 1 << 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_bytes_stay_within_the_budget() {
    let n = 2_000u64;
    let mut config = fast_config(2, 8);
    config.inflight.max_bytes = BUDGET;
    // The per-event function outputs a `u64`: charge the bodies only.
    config.inflight.output_factor = 0;
    let meta = bus_meta();
    let source = MemorySource::generated(
        n,
        Box::new(move |i| {
            let mut body = vec![0u8; RECORD_BYTES];
            body[..8].copy_from_slice(&i.to_le_bytes());
            InputRecord::new(body).with_meta(meta.clone())
        }),
    );
    let sink = MemorySink::new().with_delay(Duration::from_millis(1));
    let event_fn = |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
        Ok(Some(u64::from_le_bytes(r.body[..8].try_into().unwrap())))
    };
    let pipeline = Pipeline::new(config, policy(RECORD_BYTES), event_fn).unwrap();
    let metrics = pipeline.metrics();
    let report = tokio::time::timeout(
        Duration::from_mins(1),
        pipeline.run(source, sink, ShutdownSignal::never()),
    )
    .await
    .expect("a byte budget must not deadlock the pipeline");

    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    // Dispatched and not yet committed: never over the budget.
    let held = metrics.max_inflight_bytes();
    assert!(held > 0);
    assert!(held <= BUDGET, "held {held} bytes, budget {BUDGET}");
    // What the source handed out and was not committed: the budget plus the one batch the source
    // task holds while it waits for bytes.
    let read = report.source.max_uncommitted() * RECORD_BYTES as u64;
    let batch = 8 * RECORD_BYTES as u64;
    assert!(read <= BUDGET + batch, "read {read} bytes ahead of commits");
    assert_eq!(metrics.inflight_bytes(), 0, "every byte is given back");
}

/// Security re-review M-a (1): a source batch larger than the whole budget was dispatched as one
/// segment (the probe held 4 MiB against a 1 MiB budget). It is now cut into segments that fit,
/// so the budget holds: only a single record larger than the budget could exceed it, and the
/// configuration refuses such a record size.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_larger_than_the_budget_is_cut_to_fit() {
    const RECORD: usize = 128 * 1024;
    const SMALL_BUDGET: u64 = 512 * 1024;
    let n = 64u64;
    let mut config = fast_config(2, 8);
    config.inflight.max_bytes = SMALL_BUDGET;
    // The per-event function outputs a `u64`: charge the bodies only.
    config.inflight.output_factor = 0;
    let meta = bus_meta();
    let source = MemorySource::generated(
        n,
        Box::new(move |i| {
            let mut body = vec![0u8; RECORD];
            body[..8].copy_from_slice(&i.to_le_bytes());
            InputRecord::new(body).with_meta(meta.clone())
        }),
    );
    let event_fn = |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
        Ok(Some(u64::from_le_bytes(r.body[..8].try_into().unwrap())))
    };
    let pipeline = Pipeline::new(config, policy(RECORD), event_fn).unwrap();
    let metrics = pipeline.metrics();
    let report = tokio::time::timeout(
        Duration::from_mins(1),
        pipeline.run(
            source,
            MemorySink::new().with_delay(Duration::from_millis(2)),
            ShutdownSignal::never(),
        ),
    )
    .await
    .expect("cutting batches must not deadlock the pipeline");
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    // Every record arrived once, in order.
    let confirmed: Vec<u64> = report.sink.confirmed().iter().map(|c| c.message).collect();
    assert_eq!(confirmed, (0..n).collect::<Vec<_>>());
    let held = metrics.max_inflight_bytes();
    assert!(held > 0);
    assert!(
        held <= SMALL_BUDGET,
        "held {held} bytes, budget {SMALL_BUDGET}"
    );
    assert_eq!(metrics.inflight_bytes(), 0, "every byte is given back");
}

/// The budget must hold one record of `max_record_bytes` and its outputs: its charge.
#[test]
fn the_budget_must_hold_the_charge_of_one_record() {
    let unit = |_: &InputRecord| Ok::<_, DeadLetterReason>(Some(()));
    let mut config = fast_config(1, 8);
    config.inflight.max_bytes = 33_000;
    // The default factor, 32: a record is charged 33 times its bytes.
    assert_eq!(config.inflight.output_factor, 32);
    assert_eq!(
        Pipeline::new(config.clone(), policy(1_001), unit).err(),
        Some(ConfigError::InflightBelowRecord {
            max_bytes: 33_000,
            max_record_bytes: 1_001,
            output_factor: 32,
        })
    );
    assert!(Pipeline::new(config.clone(), policy(1_000), unit).is_ok());
    // Bodies only.
    config.inflight.max_bytes = 1_000;
    config.inflight.output_factor = 0;
    assert!(Pipeline::new(config.clone(), policy(1_001), unit).is_err());
    assert!(Pipeline::new(config, policy(1_000), unit).is_ok());
}
