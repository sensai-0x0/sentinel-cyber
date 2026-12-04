//! The `Source` trait (plan 0007 §2.1). Network sources (`AmqpSource` in `sentinel-bus`,
//! `OpenSearchSource` in `sentinel-ingest`) implement it; [`crate::MemorySource`] is the
//! in-memory one.

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use crate::record::{CommitToken, InputRecord};

/// How large a batch may be and how long a source may wait to fill it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    pub max_records: NonZeroUsize,
    /// The longest a batch stays open after its first record.
    pub max_wait: Duration,
}

/// Records read together, and the token that commits them and everything before them.
#[derive(Debug)]
pub struct SourceBatch {
    pub records: Vec<InputRecord>,
    pub commit: CommitToken,
}

/// Connection state, for readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceHealth {
    Connected,
    Reconnecting,
    /// A finite source has handed out every record, or the source was shut down.
    Ended,
}

/// A source failure. The text names operations, never record content.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SourceError {
    #[error("source is disconnected")]
    Disconnected,
    #[error("{operation} timed out after {after:?}")]
    Timeout {
        operation: &'static str,
        after: Duration,
    },
    /// The token does not belong to this source, or goes backwards.
    #[error("commit token is not valid for this source")]
    InvalidToken,
    /// The source refused the commit (`MemorySource`'s `fail_commit_at` hook).
    #[error("commit attempt {attempt} rejected")]
    CommitRejected { attempt: u64 },
    #[error("{operation} failed")]
    Transport {
        operation: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Where input records come from.
///
/// The pipeline drives a source from one task. It calls `next_batch` and `commit` alternately,
/// never concurrently, and it may drop a `next_batch` future before it completes (to serve a
/// commit or to shut down). Implementations must therefore be **cancel safe**: a dropped
/// `next_batch` loses no record; records already pulled come back from the next call
/// ([`crate::Batcher`] keeps that state).
pub trait Source: Send {
    /// Up to `limits.max_records` records, returning at most `limits.max_wait` after the first
    /// one arrives. `Ok(None)`: end of stream (finite sources only).
    fn next_batch(
        &mut self,
        limits: BatchLimits,
    ) -> impl Future<Output = Result<Option<SourceBatch>, SourceError>> + Send;

    /// Make every record in batches up to and including `token` durable as processed.
    /// Called with tokens in the order the batches were returned, only after their output is
    /// confirmed downstream.
    fn commit(
        &mut self,
        token: CommitToken,
    ) -> impl Future<Output = Result<(), SourceError>> + Send;

    /// The token that commits the first `len` records of `batch` (`1 ≤ len ≤
    /// batch.records.len()`) and every batch before it; with `len` = all of them, that is
    /// `batch.commit`. The pipeline uses it to commit everything before a suspect record, then
    /// the suspect alone (plan 0007 §5.3), so each record needs its own position: an AMQP
    /// delivery tag, an `OpenSearch` sort cursor, a memory offset.
    fn prefix_token(&self, batch: &SourceBatch, len: usize) -> CommitToken;

    /// Stop reading (AMQP `basic.cancel`). `next_batch` is not called again, but `commit` still
    /// is, for records already handed out.
    fn shutdown(&mut self) -> impl Future<Output = Result<(), SourceError>> + Send;

    fn health(&self) -> SourceHealth;
}
