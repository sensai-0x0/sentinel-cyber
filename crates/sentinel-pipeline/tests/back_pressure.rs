//! Plan 0007 P1 proving test (b): a slow sink blocks the source, and memory stays flat.
//!
//! Memory is measured as records read and not yet committed: everything the pipeline holds
//! (channels, workers, merge buffer, open and committing epochs) is one of those. The source
//! generates records on demand, so it holds none itself.

#![cfg(test)]

mod common;

use std::time::Duration;

use common::{bus_meta, policy};
use sentinel_pipeline::{
    Channel, DeadLetterReason, InputRecord, MemorySink, MemorySource, Pipeline, PipelineConfig,
    RunEnd, ShutdownSignal,
};

const RECORDS: u64 = 1_000_000;

/// The most records the pipeline can hold, from its channel and epoch sizes.
fn bound(config: &PipelineConfig) -> u64 {
    let workers = config.worker_count().get() as u64;
    let batch = config.batch.max_records.get() as u64;
    // Read but not dispatched (1), in-flight window (4W: dispatch channel, workers, processed
    // channel, merge buffer), merge → commit queue.
    let batches = 1 + 4 * workers + config.commit.queue_batches.get() as u64;
    // The epoch being committed and the one being assembled each close at most one batch past
    // `commit.max_records`.
    let epochs = 2 * (config.commit.max_records + batch);
    batches * batch + epochs
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_sink_blocks_the_source_with_flat_memory() {
    let config = PipelineConfig {
        workers: std::num::NonZeroUsize::new(2),
        ..PipelineConfig::default()
    };
    let bound = bound(&config);
    assert!(
        bound < RECORDS / 15,
        "the bound must be far below the input: {bound}"
    );

    let meta = bus_meta();
    let source = MemorySource::generated(
        RECORDS,
        Box::new(move |i| InputRecord::new(i.to_le_bytes().to_vec()).with_meta(meta.clone())),
    );
    // One output per 64 records, so every epoch publishes; each publish takes 20 ms.
    let sink = MemorySink::new().with_delay(Duration::from_millis(20));
    let event_fn = |r: &InputRecord| -> Result<Option<u64>, DeadLetterReason> {
        let i = u64::from_le_bytes(r.body.as_slice().try_into().unwrap());
        Ok((i % 64 == 0).then_some(i))
    };
    let pipeline = Pipeline::new(config, policy(1 << 20), event_fn).unwrap();
    let metrics = pipeline.metrics();
    let report = pipeline.run(source, sink, ShutdownSignal::never()).await;

    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), RECORDS);
    assert_eq!(report.sink.confirmed().len() as u64, RECORDS / 64);
    let held = report.source.max_uncommitted();
    assert!(held <= bound, "held {held} records, bound {bound}");
    // The pipeline's own gauge samples at dispatch rather than at read, so it can differ from the
    // source's count by a batch either way; it obeys the same bound.
    let gauge = metrics.max_uncommitted_records();
    assert!(gauge <= bound, "gauge {gauge}, bound {bound}");
    assert!(
        metrics.blocked(Channel::Dispatch) > Duration::from_millis(500),
        "the source must have waited on back-pressure: {:?}",
        metrics.blocked(Channel::Dispatch)
    );
}
