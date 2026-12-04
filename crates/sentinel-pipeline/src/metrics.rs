//! Pipeline counters (plan 0007 §6.6). Lock-free atomics, updated per batch, never per field.
//! Labels are bounded enums only. Prometheus text encoding is added with the HTTP endpoint
//! (phase P8); this registry holds the values it will read.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::dead_letter::DeadLetterKind;

/// The `outcome` label of `sentinel_records_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    Signal,
    NoHit,
    DeadLetter,
}

impl Outcome {
    pub const ALL: [Self; 3] = [Self::Signal, Self::NoHit, Self::DeadLetter];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::NoHit => "no_hit",
            Self::DeadLetter => "dead_letter",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Signal => 0,
            Self::NoHit => 1,
            Self::DeadLetter => 2,
        }
    }
}

/// The `channel` label of `sentinel_channel_blocked_seconds_total`: which sender waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Channel {
    /// Source → workers, including the in-flight window.
    Dispatch,
    /// Workers → merge.
    Processed,
    /// Merge → commit controller.
    Commit,
}

impl Channel {
    pub const ALL: [Self; 3] = [Self::Dispatch, Self::Processed, Self::Commit];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dispatch => "dispatch",
            Self::Processed => "processed",
            Self::Commit => "commit",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Dispatch => 0,
            Self::Processed => 1,
            Self::Commit => 2,
        }
    }
}

/// Every pipeline counter.
#[derive(Debug, Default)]
pub struct Metrics {
    records: [AtomicU64; 3],
    dead_letters: [AtomicU64; DeadLetterKind::ALL.len()],
    blocked_nanos: [AtomicU64; 3],
    batches: AtomicU64,
    dispatched_records: AtomicU64,
    committed_records: AtomicU64,
    max_uncommitted_records: AtomicU64,
    inflight_bytes: AtomicU64,
    max_inflight_bytes: AtomicU64,
    epochs_committed: AtomicU64,
    publish_retries: AtomicU64,
    commit_retries: AtomicU64,
    source_errors: AtomicU64,
}

fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

fn get(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

impl Metrics {
    pub(crate) fn record_outcomes(&self, signals: u64, no_hits: u64, dead: &[DeadLetterKind]) {
        let [s, n, d] = &self.records;
        add(s, signals);
        add(n, no_hits);
        add(d, dead.len() as u64);
        for kind in dead {
            if let Some(c) = self.dead_letters.get(kind.index()) {
                add(c, 1);
            }
        }
    }

    /// A dead letter republished under the last-resort `unpublishable` kind. Its original
    /// kind was counted when the record was processed.
    pub(crate) fn record_unpublishable(&self) {
        if let Some(c) = self.dead_letters.get(DeadLetterKind::Unpublishable.index()) {
            add(c, 1);
        }
    }

    pub(crate) fn record_blocked(&self, channel: Channel, waited: Duration) {
        if let Some(c) = self.blocked_nanos.get(channel.index()) {
            add(c, u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX));
        }
    }

    pub(crate) fn record_dispatch(&self, records: u64) {
        add(&self.batches, 1);
        let dispatched = self
            .dispatched_records
            .fetch_add(records, Ordering::Relaxed)
            + records;
        let in_flight = dispatched.saturating_sub(get(&self.committed_records));
        self.max_uncommitted_records
            .fetch_max(in_flight, Ordering::Relaxed);
    }

    pub(crate) fn record_commit(&self, records: u64) {
        add(&self.committed_records, records);
        add(&self.epochs_committed, 1);
    }

    /// Bytes charged to the in-flight budget at dispatch.
    pub(crate) fn record_bytes_dispatched(&self, bytes: u64) {
        let held = self.inflight_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.max_inflight_bytes.fetch_max(held, Ordering::Relaxed);
    }

    /// Charged bytes given back when their epoch committed.
    pub(crate) fn record_bytes_committed(&self, bytes: u64) {
        self.inflight_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_publish_retry(&self) {
        add(&self.publish_retries, 1);
    }

    pub(crate) fn record_commit_retry(&self) {
        add(&self.commit_retries, 1);
    }

    pub(crate) fn record_source_error(&self) {
        add(&self.source_errors, 1);
    }

    /// `sentinel_records_total{outcome}`.
    #[must_use]
    pub fn records(&self, outcome: Outcome) -> u64 {
        self.records.get(outcome.index()).map_or(0, get)
    }

    /// `sentinel_dead_letters_total{kind}`.
    #[must_use]
    pub fn dead_letters(&self, kind: DeadLetterKind) -> u64 {
        self.dead_letters.get(kind.index()).map_or(0, get)
    }

    /// Dead letters that fell back to the `unpublishable` kind.
    #[must_use]
    pub fn unpublishable(&self) -> u64 {
        self.dead_letters(DeadLetterKind::Unpublishable)
    }

    /// `sentinel_channel_blocked_seconds_total{channel}`.
    #[must_use]
    pub fn blocked(&self, channel: Channel) -> Duration {
        Duration::from_nanos(self.blocked_nanos.get(channel.index()).map_or(0, get))
    }

    #[must_use]
    pub fn batches(&self) -> u64 {
        get(&self.batches)
    }

    /// Records handed to the workers.
    #[must_use]
    pub fn dispatched_records(&self) -> u64 {
        get(&self.dispatched_records)
    }

    /// Records whose epoch the source has committed.
    #[must_use]
    pub fn committed_records(&self) -> u64 {
        get(&self.committed_records)
    }

    /// Records dispatched and not yet committed: the pipeline's memory in records.
    #[must_use]
    pub fn uncommitted_records(&self) -> u64 {
        self.dispatched_records()
            .saturating_sub(self.committed_records())
    }

    /// The highest [`Metrics::uncommitted_records`] seen at a dispatch.
    #[must_use]
    pub fn max_uncommitted_records(&self) -> u64 {
        get(&self.max_uncommitted_records)
    }

    /// Bytes charged at dispatch and not yet given back: record bodies × (1 +
    /// `inflight.output_factor`), see [`crate::InflightConfig`].
    #[must_use]
    pub fn inflight_bytes(&self) -> u64 {
        get(&self.inflight_bytes)
    }

    /// The highest [`Metrics::inflight_bytes`] seen.
    #[must_use]
    pub fn max_inflight_bytes(&self) -> u64 {
        get(&self.max_inflight_bytes)
    }

    #[must_use]
    pub fn epochs_committed(&self) -> u64 {
        get(&self.epochs_committed)
    }

    /// `sentinel_publish_retries_total`.
    #[must_use]
    pub fn publish_retries(&self) -> u64 {
        get(&self.publish_retries)
    }

    /// Failed `Source::commit` attempts that were retried.
    #[must_use]
    pub fn commit_retries(&self) -> u64 {
        get(&self.commit_retries)
    }

    #[must_use]
    pub fn source_errors(&self) -> u64 {
        get(&self.source_errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_label() {
        let m = Metrics::default();
        m.record_outcomes(
            2,
            3,
            &[
                DeadLetterKind::Malformed,
                DeadLetterKind::Malformed,
                DeadLetterKind::Poison,
            ],
        );
        assert_eq!(m.records(Outcome::Signal), 2);
        assert_eq!(m.records(Outcome::NoHit), 3);
        assert_eq!(m.records(Outcome::DeadLetter), 3);
        assert_eq!(m.dead_letters(DeadLetterKind::Malformed), 2);
        assert_eq!(m.dead_letters(DeadLetterKind::Poison), 1);
        assert_eq!(m.dead_letters(DeadLetterKind::Oversized), 0);
    }

    #[test]
    fn tracks_the_uncommitted_high_water_mark() {
        let m = Metrics::default();
        m.record_dispatch(10);
        m.record_dispatch(10);
        m.record_commit(15);
        m.record_dispatch(1);
        assert_eq!(m.uncommitted_records(), 6);
        assert_eq!(m.max_uncommitted_records(), 20);
        assert_eq!(m.batches(), 3);
        assert_eq!(m.epochs_committed(), 1);
    }
}
