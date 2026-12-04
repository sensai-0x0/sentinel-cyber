//! `sentinel-pipeline`: the runtime of `sentineld` (plan 0007, ADR 0009).
//!
//! It turns every input record into exactly one of two outcomes, with nothing silently lost: an
//! output confirmed by the [`Sink`], or a [`DeadLetter`] with a typed, content-free reason. A
//! record is committed at its [`Source`] only after that outcome is durable downstream.
//!
//! - [`Source`] and [`Sink`] are the transport traits. Network crates implement them
//!   (`sentinel-bus`, `sentinel-ingest`); [`MemorySource`] and [`MemorySink`] run everything in
//!   memory, so the whole pipeline is tested without a broker.
//! - [`Batcher`] cuts micro-batches by size and time, cancel safe.
//! - [`classify`] checks headers and size before any parse; [`process_record`] runs the
//!   pluggable [`EventFn`] on worker threads with `catch_unwind`.
//! - [`InOrder`] restores source order after the workers.
//! - [`Pipeline::run`] wires it together with bounded channels, an in-flight window, epoch
//!   commits and graceful shutdown.
//!
//! Event content is hostile. No type here prints a body or a header value in `Debug`, and no
//! reason, log field or metric label carries one.

// Every record runs under `catch_unwind` (plan 0007 §5.2): with `panic = "abort"` one bad record
// would kill the process, and its redelivery would stall the stream.
#[cfg(panic = "abort")]
compile_error!(
    "sentinel-pipeline needs panic = \"unwind\": it catches a panic per record and dead-letters it"
);

mod backoff;
mod batcher;
mod classify;
mod config;
mod dead_letter;
mod health;
mod memory;
mod merge;
mod metrics;
mod pipeline;
mod record;
mod sink;
mod source;
mod watchdog;
mod worker;

pub use backoff::{Backoff, BackoffConfig};
pub use batcher::Batcher;
pub use classify::{Admission, ClassifyPolicy, HeaderPolicy, classify};
pub use config::{
    BatchConfig, CommitConfig, ConfigError, InflightConfig, MAX_DURATION_MS, PipelineConfig,
    ReadinessConfig, ShutdownConfig, WatchdogConfig,
};
pub use dead_letter::{DeadLetter, DeadLetterKind, DeadLetterReason, MAX_REASON_BYTES, Stage};
pub use health::{Health, NotReady};
pub use memory::{
    Confirmed, ConfirmedDeadLetter, MemorySink, MemorySource, RecordGenerator, Ticker,
};
pub use merge::{InOrder, MergeError};
pub use metrics::{Channel, Metrics, Outcome};
pub use pipeline::{
    Pipeline, PipelineFault, RunEnd, RunReport, ShutdownSignal, ShutdownTrigger, shutdown_channel,
};
pub use record::{CommitToken, InputRecord, RecordMeta};
pub use sink::{Sink, SinkError, SinkHealth};
pub use source::{BatchLimits, Source, SourceBatch, SourceError, SourceHealth};
pub use watchdog::Stall;
pub use worker::{EventFn, Normalise, NormaliseStage, RecordOutcome, process_record};
