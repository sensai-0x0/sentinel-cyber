//! Security re-review of plan 0007 P1, M-a (2): the byte budget charged record bodies only, while
//! the outputs made from them stay in the open epoch until it commits. A normalised event can
//! hold many times its record's bytes (13× in the reviewer's probe, 22× measured for an
//! `event_data` array of zeros), so the budget did not bound what the pipeline held. Each segment
//! is now charged `body × (1 + inflight.output_factor)` at dispatch.
//!
//! One test per binary: it counts live outputs in a global.

#![cfg(test)]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{bus_meta, fast_config, policy};
use sentinel_pipeline::{
    DeadLetter, DeadLetterReason, InputRecord, MemorySource, Pipeline, RunEnd, ShutdownSignal,
    Sink, SinkError, SinkHealth,
};

const RECORD: usize = 4 * 1024;
/// Each output holds 16 times its record's bytes, within the default factor.
const AMPLIFICATION: usize = 16;
const BUDGET: u64 = 1 << 20;

static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

/// An output that counts the heap bytes it holds while it lives.
struct Blob(Vec<u8>);

impl Blob {
    fn new(len: usize) -> Self {
        let live = LIVE.fetch_add(len as u64, Ordering::SeqCst) + len as u64;
        PEAK.fetch_max(live, Ordering::SeqCst);
        Self(vec![1; len])
    }
}

impl Drop for Blob {
    fn drop(&mut self) {
        LIVE.fetch_sub(self.0.len() as u64, Ordering::SeqCst);
    }
}

/// Confirms everything after a short delay and keeps nothing, so only the pipeline holds outputs.
struct Discard {
    published: u64,
}

impl Sink for Discard {
    type Message = Blob;

    fn publish_dead_letters(
        &mut self,
        _: &[DeadLetter],
    ) -> impl Future<Output = Result<(), SinkError>> + Send {
        std::future::ready(Ok(()))
    }

    async fn publish(&mut self, messages: &[Blob]) -> Result<(), SinkError> {
        tokio::time::sleep(Duration::from_millis(2)).await;
        self.published += messages.len() as u64;
        Ok(())
    }

    fn health(&self) -> SinkHealth {
        SinkHealth::Connected
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outputs_are_charged_to_the_byte_budget() {
    let n = 600u64;
    let mut config = fast_config(2, 8);
    config.inflight.max_bytes = BUDGET;
    let meta = bus_meta();
    let source = MemorySource::generated(
        n,
        Box::new(move |_| InputRecord::new(vec![0; RECORD]).with_meta(meta.clone())),
    );
    let event_fn = |r: &InputRecord| -> Result<Option<Blob>, DeadLetterReason> {
        Ok(Some(Blob::new(r.body.len() * AMPLIFICATION)))
    };
    let pipeline = Pipeline::new(config, policy(RECORD), event_fn).unwrap();
    let metrics = pipeline.metrics();
    let report = tokio::time::timeout(
        Duration::from_mins(1),
        pipeline.run(source, Discard { published: 0 }, ShutdownSignal::never()),
    )
    .await
    .expect("charging outputs must not deadlock the pipeline");
    assert_eq!(report.end, RunEnd::EndOfStream);
    assert_eq!(report.source.committed_end(), n);
    assert_eq!(report.sink.published, n);
    let peak = PEAK.load(Ordering::SeqCst);
    assert!(peak > 0);
    assert!(peak <= BUDGET, "outputs held {peak} bytes, budget {BUDGET}");
    let charged = metrics.max_inflight_bytes();
    assert!(
        charged <= BUDGET,
        "charged {charged} bytes, budget {BUDGET}"
    );
    assert_eq!(metrics.inflight_bytes(), 0, "every byte is given back");
    assert_eq!(LIVE.load(Ordering::SeqCst), 0);
}
