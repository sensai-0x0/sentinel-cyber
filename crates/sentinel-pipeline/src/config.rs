//! Pipeline configuration: the `batch`, `commit`, `retry`, `shutdown` and `readiness` sections of
//! the `sentineld` JSON config (plan 0007 §6.2; the format is JSON by decision). Durations are
//! integer milliseconds. Unknown keys are refused.

use std::num::NonZeroUsize;
use std::time::Duration;

use serde::Deserialize;

use crate::backoff::BackoffConfig;
use crate::source::BatchLimits;

/// Everything the runtime needs besides the source, the sink and the per-event function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PipelineConfig {
    /// Worker threads. Default: available parallelism − 2, at least 1. Set it in production.
    pub workers: Option<NonZeroUsize>,
    pub batch: BatchConfig,
    pub commit: CommitConfig,
    pub retry: BackoffConfig,
    pub shutdown: ShutdownConfig,
    pub readiness: ReadinessConfig,
}

/// Source micro-batches: `max_records` or `max_wait_ms` after the first record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BatchConfig {
    pub max_records: NonZeroUsize,
    pub max_wait_ms: u64,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_records: NonZeroUsize::new(512).unwrap_or(NonZeroUsize::MIN),
            max_wait_ms: 20,
        }
    }
}

impl BatchConfig {
    #[must_use]
    pub fn limits(&self) -> BatchLimits {
        BatchLimits {
            max_records: self.max_records,
            max_wait: Duration::from_millis(self.max_wait_ms),
        }
    }
}

/// Epochs (ADR 0009 §2): an epoch closes after `interval_ms` or `max_records`, then commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CommitConfig {
    pub interval_ms: u64,
    pub max_records: u64,
    /// Processed batches queued between the merge and the commit controller.
    pub queue_batches: NonZeroUsize,
    /// One sink call, confirms included. A timed-out call is retried.
    pub publish_timeout_ms: u64,
    /// One `Source::commit` call.
    pub source_commit_timeout_ms: u64,
}

impl Default for CommitConfig {
    fn default() -> Self {
        Self {
            interval_ms: 250,
            max_records: 8192,
            queue_batches: NonZeroUsize::new(64).unwrap_or(NonZeroUsize::MIN),
            publish_timeout_ms: 10_000,
            source_commit_timeout_ms: 10_000,
        }
    }
}

/// Graceful shutdown: drain and commit within `deadline_ms`, or exit without acking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ShutdownConfig {
    pub deadline_ms: u64,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            deadline_ms: 20_000,
        }
    }
}

/// When `/readyz` fails (plan 0007 §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReadinessConfig {
    /// The source blocked on back-pressure for longer than this.
    pub max_blocked_ms: u64,
    /// Publishing failing for longer than this.
    pub max_publish_failing_ms: u64,
}

impl Default for ReadinessConfig {
    fn default() -> Self {
        Self {
            max_blocked_ms: 60_000,
            max_publish_failing_ms: 30_000,
        }
    }
}

/// A configuration the pipeline refuses to run with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("{field} must be greater than zero")]
    Zero { field: &'static str },
}

impl PipelineConfig {
    /// Refuse values that would stall the pipeline: a zero timeout never lets a publish or a
    /// commit succeed, and a zero epoch size never closes.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let checks = [
            ("commit.max_records", self.commit.max_records),
            ("commit.publish_timeout_ms", self.commit.publish_timeout_ms),
            (
                "commit.source_commit_timeout_ms",
                self.commit.source_commit_timeout_ms,
            ),
            ("shutdown.deadline_ms", self.shutdown.deadline_ms),
        ];
        match checks.iter().find(|(_, v)| *v == 0) {
            Some((field, _)) => Err(ConfigError::Zero { field }),
            None => Ok(()),
        }
    }

    /// The worker count: `workers`, or available parallelism − 2, at least 1.
    #[must_use]
    pub fn worker_count(&self) -> NonZeroUsize {
        self.workers.unwrap_or_else(|| {
            let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
            NonZeroUsize::new(cores.saturating_sub(2)).unwrap_or(NonZeroUsize::MIN)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_plan() {
        let c = PipelineConfig::default();
        assert_eq!(c.batch.max_records.get(), 512);
        assert_eq!(c.batch.limits().max_wait, Duration::from_millis(20));
        assert_eq!(c.commit.interval_ms, 250);
        assert_eq!(c.commit.max_records, 8192);
        assert_eq!(c.commit.queue_batches.get(), 64);
        assert_eq!(c.shutdown.deadline_ms, 20_000);
        assert_eq!(c.readiness.max_blocked_ms, 60_000);
        assert_eq!(c.readiness.max_publish_failing_ms, 30_000);
        assert_eq!((c.retry.base_ms, c.retry.cap_ms), (100, 30_000));
        assert!(c.worker_count().get() >= 1);
        c.validate().unwrap();
    }

    #[test]
    fn parses_json_with_partial_sections() {
        let c: PipelineConfig =
            serde_json::from_str(r#"{"workers": 3, "commit": {"interval_ms": 50}}"#).unwrap();
        assert_eq!(c.worker_count().get(), 3);
        assert_eq!(c.commit.interval_ms, 50);
        assert_eq!(c.commit.max_records, 8192);
    }

    #[test]
    fn refuses_unknown_keys_and_zero_values() {
        assert!(serde_json::from_str::<PipelineConfig>(r#"{"batch": {"size": 1}}"#).is_err());
        assert!(serde_json::from_str::<PipelineConfig>(r#"{"workers": 0}"#).is_err());
        let c: PipelineConfig =
            serde_json::from_str(r#"{"commit": {"publish_timeout_ms": 0}}"#).unwrap();
        assert_eq!(
            c.validate(),
            Err(ConfigError::Zero {
                field: "commit.publish_timeout_ms"
            })
        );
    }
}
