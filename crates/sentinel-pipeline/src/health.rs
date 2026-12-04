//! Readiness state (plan 0007 §6.4): what the pipeline knows about itself. The HTTP endpoint
//! (phase P8) adds rules loaded and signal-log recovery, which live outside this crate.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::ReadinessConfig;
use crate::sink::SinkHealth;
use crate::source::SourceHealth;

/// Why `/readyz` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotReady {
    SourceNotConnected,
    SinkNotConnected,
    /// The source has been blocked on back-pressure longer than `readiness.max_blocked_ms`.
    BackPressure,
    /// Publishing has been failing longer than `readiness.max_publish_failing_ms`.
    PublishFailing,
    ShuttingDown,
}

const UNSET: u64 = u64::MAX;

/// Shared readiness flags, written by the pipeline tasks.
#[derive(Debug)]
pub struct Health {
    base: Instant,
    source: AtomicU8,
    sink: AtomicU8,
    blocked_since: AtomicU64,
    publish_failing_since: AtomicU64,
    shutting_down: AtomicBool,
}

impl Default for Health {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl Health {
    /// Fresh state: nothing connected yet, nothing blocked or failing.
    #[must_use]
    pub fn new(base: Instant) -> Self {
        Self {
            base,
            source: AtomicU8::new(0),
            sink: AtomicU8::new(0),
            blocked_since: AtomicU64::new(UNSET),
            publish_failing_since: AtomicU64::new(UNSET),
            shutting_down: AtomicBool::new(false),
        }
    }

    fn offset(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.base).as_nanos())
            .unwrap_or(UNSET - 1)
            .min(UNSET - 1)
    }

    fn since(&self, slot: &AtomicU64, now: Instant) -> Option<Duration> {
        match slot.load(Ordering::Relaxed) {
            UNSET => None,
            at => Some(
                Duration::from_nanos(self.offset(now)).saturating_sub(Duration::from_nanos(at)),
            ),
        }
    }

    pub(crate) fn set_source(&self, health: SourceHealth) {
        let connected = matches!(health, SourceHealth::Connected | SourceHealth::Ended);
        self.source.store(u8::from(connected), Ordering::Relaxed);
    }

    pub(crate) fn set_sink(&self, health: SinkHealth) {
        let connected = matches!(health, SinkHealth::Connected);
        self.sink.store(u8::from(connected), Ordering::Relaxed);
    }

    pub(crate) fn set_blocked(&self, since: Option<Instant>) {
        let value = since.map_or(UNSET, |at| self.offset(at));
        self.blocked_since.store(value, Ordering::Relaxed);
    }

    /// Mark publishing as failing from `at`, unless it already is.
    pub(crate) fn publish_failed(&self, at: Instant) {
        let _ = self.publish_failing_since.compare_exchange(
            UNSET,
            self.offset(at),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    pub(crate) fn publish_succeeded(&self) {
        self.publish_failing_since.store(UNSET, Ordering::Relaxed);
    }

    pub(crate) fn set_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
    }

    /// Every reason the pipeline is not ready at `now`; empty means ready.
    #[must_use]
    pub fn not_ready(&self, now: Instant, config: &ReadinessConfig) -> Vec<NotReady> {
        let mut reasons = Vec::new();
        if self.shutting_down.load(Ordering::Relaxed) {
            reasons.push(NotReady::ShuttingDown);
        }
        if self.source.load(Ordering::Relaxed) == 0 {
            reasons.push(NotReady::SourceNotConnected);
        }
        if self.sink.load(Ordering::Relaxed) == 0 {
            reasons.push(NotReady::SinkNotConnected);
        }
        if self
            .since(&self.blocked_since, now)
            .is_some_and(|d| d > Duration::from_millis(config.max_blocked_ms))
        {
            reasons.push(NotReady::BackPressure);
        }
        if self
            .since(&self.publish_failing_since, now)
            .is_some_and(|d| d > Duration::from_millis(config.max_publish_failing_ms))
        {
            reasons.push(NotReady::PublishFailing);
        }
        reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ReadinessConfig {
        ReadinessConfig {
            max_blocked_ms: 1_000,
            max_publish_failing_ms: 500,
        }
    }

    #[test]
    fn readiness_transitions() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        let at = |ms| t0 + Duration::from_millis(ms);
        assert_eq!(
            h.not_ready(t0, &cfg()),
            [NotReady::SourceNotConnected, NotReady::SinkNotConnected]
        );
        h.set_source(SourceHealth::Connected);
        h.set_sink(SinkHealth::Connected);
        let unexpected = h.not_ready(t0, &cfg());
        assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");

        h.set_blocked(Some(at(100)));
        let unexpected = h.not_ready(at(1_100), &cfg());
        assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");
        assert_eq!(h.not_ready(at(1_101), &cfg()), [NotReady::BackPressure]);
        h.set_blocked(None);
        let unexpected = h.not_ready(at(5_000), &cfg());
        assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");

        h.publish_failed(at(1_000));
        h.publish_failed(at(1_400)); // keeps the first failure time
        assert_eq!(h.not_ready(at(1_501), &cfg()), [NotReady::PublishFailing]);
        h.publish_succeeded();
        let unexpected = h.not_ready(at(9_000), &cfg());
        assert!(unexpected.is_empty(), "expected none, got {unexpected:?}");

        h.set_sink(SinkHealth::Reconnecting);
        h.set_shutting_down();
        assert_eq!(
            h.not_ready(at(9_000), &cfg()),
            [NotReady::ShuttingDown, NotReady::SinkNotConnected]
        );
    }
}
