//! The `Sink` trait: where an epoch's output goes before its records are committed
//! (plan 0007 §3.3, §3.6). `AmqpSink` (`sentinel-bus`) implements it with publisher confirms;
//! [`crate::MemorySink`] is the in-memory one.

use std::future::Future;
use std::time::Duration;

use crate::dead_letter::DeadLetter;

/// Connection state, for readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SinkHealth {
    /// Connected, and in confirm mode where the transport has one.
    Connected,
    Reconnecting,
}

/// A publish failure. Every one is retried; nothing is committed while it persists.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SinkError {
    #[error("sink is disconnected")]
    Disconnected,
    #[error("{operation} timed out after {after:?}")]
    Timeout {
        operation: &'static str,
        after: Duration,
    },
    /// The broker nacked a publish.
    #[error("publish was nacked")]
    Nacked,
    /// A `mandatory` publish found no queue and came back.
    #[error("publish was returned unroutable")]
    Unroutable,
    /// The sink refused the publish (`MemorySink`'s failure hook).
    #[error("publish attempt {attempt} rejected")]
    Rejected { attempt: u64 },
    #[error("{operation} failed")]
    Transport {
        operation: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Where an epoch's dead letters and messages are published.
///
/// Each call returns `Ok` only once **every** item it was given is durable downstream (all
/// publisher confirms received). A call may be retried with the same items after an error or a
/// timeout, so consumers must upsert (ADR 0009 §8). The pipeline may drop a call's future after
/// its timeout and retry.
pub trait Sink: Send {
    /// What the pipeline publishes (`IncidentMessage` from phase P5 on).
    type Message: Send + Sync + 'static;

    /// Publish dead letters with their typed reasons and await every confirm.
    fn publish_dead_letters(
        &mut self,
        letters: &[DeadLetter],
    ) -> impl Future<Output = Result<(), SinkError>> + Send;

    /// Publish messages and await every confirm.
    fn publish(
        &mut self,
        messages: &[Self::Message],
    ) -> impl Future<Output = Result<(), SinkError>> + Send;

    fn health(&self) -> SinkHealth;
}
