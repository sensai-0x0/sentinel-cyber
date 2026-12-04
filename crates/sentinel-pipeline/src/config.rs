//! Pipeline configuration: the `batch`, `commit`, `retry`, `shutdown` and `readiness` sections of
//! the `sentineld` JSON config (plan 0007 §6.2; the format is JSON by decision). Durations are
//! integer milliseconds. Unknown keys are refused.

use std::num::NonZeroUsize;
use std::time::Duration;

use serde::Deserialize;

use crate::backoff::BackoffConfig;
use crate::classify::ClassifyPolicy;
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
    pub watchdog: WatchdogConfig,
    pub inflight: InflightConfig,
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

/// The liveness watchdog (security review of plan 0007 P1, H1): a record that runs longer than
/// `record_budget_ms` (or a batch missing from the merge that long) is a hang. The run then
/// drains what it can commit and ends with `RunEnd::Stalled`; the binary exits non-zero and the
/// orchestrator restarts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WatchdogConfig {
    /// Far above the S0 budget (50 µs p99 per event), so only a hang trips it.
    pub record_budget_ms: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            record_budget_ms: 30_000,
        }
    }
}

/// The byte budget for what the pipeline holds in flight (security review of plan 0007 P1, M2,
/// and its re-review, M-a).
///
/// **What it bounds.** A segment is charged `body bytes × (1 + output_factor)`
/// ([`InflightConfig::charge`]) when it is dispatched and gives the charge back when its epoch
/// commits (or when the run drops it). The charge covers the record bodies, the dead letters made
/// from them (a dead letter keeps its body) and the outputs, as long as no output holds more than
/// `1 + output_factor` times its record's bytes. A source batch is cut so that each segment's
/// charge fits the budget, and `max_bytes` must hold the charge of one record of
/// `ClassifyPolicy::max_record_bytes`, so the charges in flight never exceed `max_bytes`.
///
/// **The factor is a documented estimate, not a measurement.** Outputs are not sized at run time.
/// The default, 32, covers the default normalisers' worst retained output measured: 22× the
/// record for an `event_data` array of zeros (13× for 100 000 small keys, 7× for a long
/// `ParentImage`, which is copied into several fields). By construction a 2-byte JSON array
/// element becomes a 32-byte `serde_json::Value` (with up to 2× vector headroom, about 32×), plus
/// 1× for `raw_data`. An output above its factor is neither refused nor measured: the budget then
/// undercounts by the difference. Raise the factor for a per-event function that amplifies more;
/// 0 charges record bodies only, which suits a function whose outputs are small and fixed.
///
/// **What it does not bound.**
/// - Read-ahead: records a source has read but not dispatched. The source task holds the rest of
///   at most one source batch (`batch.max_records` records) while it waits for budget. An AMQP
///   source also holds up to `prefetch` unacked deliveries, up to `prefetch × max_record_bytes`
///   (4096 × 4 MiB = 16 GiB at the defaults); size the container for `max_bytes` plus that, or
///   lower `prefetch` until the product fits.
/// - Work inside a worker: a record being processed holds its body, its parse tree and its output
///   at once (about 31× the record at the measured peak), once for each of the W workers.
/// - The sink's own buffers while it publishes an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InflightConfig {
    pub max_bytes: u64,
    /// How many times its record's bytes an output may hold, beyond the record itself.
    pub output_factor: u32,
}

impl Default for InflightConfig {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 20,
            output_factor: 32,
        }
    }
}

impl InflightConfig {
    /// What a record of `body_bytes` is charged: `body_bytes × (1 + output_factor)`, saturating.
    #[must_use]
    pub fn charge(&self, body_bytes: u64) -> u64 {
        body_bytes.saturating_mul(u64::from(self.output_factor) + 1)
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

/// The longest duration any setting may hold: one day. Every deadline is `Instant::now() + d`,
/// and a bounded `d` cannot overflow it.
pub const MAX_DURATION_MS: u64 = 86_400_000;

/// A configuration the pipeline refuses to run with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("{field} must be greater than zero")]
    Zero { field: &'static str },
    #[error("{field} must be at most {max_ms} ms")]
    TooLong { field: &'static str, max_ms: u64 },
    #[error("retry.cap_ms must be at least retry.base_ms")]
    CapBelowBase,
    #[error(
        "inflight.max_bytes ({max_bytes}) must hold one record of max_record_bytes \
         ({max_record_bytes}) charged × (1 + inflight.output_factor ({output_factor}))"
    )]
    InflightBelowRecord {
        max_bytes: u64,
        max_record_bytes: u64,
        output_factor: u32,
    },
    #[error("the classify policy's delivery_limit ({limit}) must be at least 2")]
    DeliveryLimitBelowTwo { limit: u32 },
}

impl PipelineConfig {
    /// Refuse values that would stall the pipeline or overflow a deadline: a zero timeout never
    /// lets a publish or a commit succeed, a zero epoch size never closes, a zero backoff base
    /// retries in a hot loop, and a duration over [`MAX_DURATION_MS`] could overflow
    /// `Instant + Duration`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let non_zero = [
            ("commit.max_records", self.commit.max_records),
            ("commit.publish_timeout_ms", self.commit.publish_timeout_ms),
            (
                "commit.source_commit_timeout_ms",
                self.commit.source_commit_timeout_ms,
            ),
            ("shutdown.deadline_ms", self.shutdown.deadline_ms),
            ("retry.base_ms", self.retry.base_ms),
            ("watchdog.record_budget_ms", self.watchdog.record_budget_ms),
        ];
        if let Some((field, _)) = non_zero.iter().find(|(_, v)| *v == 0) {
            return Err(ConfigError::Zero { field });
        }
        let durations = [
            ("batch.max_wait_ms", self.batch.max_wait_ms),
            ("commit.interval_ms", self.commit.interval_ms),
            ("commit.publish_timeout_ms", self.commit.publish_timeout_ms),
            (
                "commit.source_commit_timeout_ms",
                self.commit.source_commit_timeout_ms,
            ),
            ("retry.base_ms", self.retry.base_ms),
            ("retry.cap_ms", self.retry.cap_ms),
            ("shutdown.deadline_ms", self.shutdown.deadline_ms),
            ("readiness.max_blocked_ms", self.readiness.max_blocked_ms),
            (
                "readiness.max_publish_failing_ms",
                self.readiness.max_publish_failing_ms,
            ),
            ("watchdog.record_budget_ms", self.watchdog.record_budget_ms),
        ];
        if let Some((field, _)) = durations.iter().find(|(_, v)| *v > MAX_DURATION_MS) {
            return Err(ConfigError::TooLong {
                field,
                max_ms: MAX_DURATION_MS,
            });
        }
        if self.retry.cap_ms < self.retry.base_ms {
            return Err(ConfigError::CapBelowBase);
        }
        Ok(())
    }

    /// [`PipelineConfig::validate`], and against the classify policy: the byte budget must hold
    /// the charge of one record of `max_record_bytes`, and a delivery limit must be at least 2 (below that,
    /// every first delivery is a last one and every record would be isolated).
    pub fn validate_with(&self, policy: &ClassifyPolicy) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(limit) = policy.delivery_limit.filter(|limit| *limit < 2) {
            return Err(ConfigError::DeliveryLimitBelowTwo { limit });
        }
        let max_record_bytes = u64::try_from(policy.max_record_bytes).unwrap_or(u64::MAX);
        if self.inflight.max_bytes < self.inflight.charge(max_record_bytes) {
            return Err(ConfigError::InflightBelowRecord {
                max_bytes: self.inflight.max_bytes,
                max_record_bytes,
                output_factor: self.inflight.output_factor,
            });
        }
        Ok(())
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
        assert_eq!(c.watchdog.record_budget_ms, 30_000);
        assert_eq!(c.inflight.max_bytes, 256 << 20);
        assert_eq!(c.inflight.output_factor, 32);
        assert_eq!(c.inflight.charge(1_000), 33_000);
        assert_eq!(c.inflight.charge(u64::MAX), u64::MAX);
        // The default budget holds the default 4 MiB record many times over.
        c.validate_with(&ClassifyPolicy::source_built(4 << 20))
            .unwrap();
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

    /// L2: a zero backoff base never grows, and a huge duration overflows `Instant + Duration`.
    #[test]
    fn refuses_zero_backoff_and_durations_that_could_overflow() {
        let parse = |json: &str| {
            serde_json::from_str::<PipelineConfig>(json)
                .unwrap()
                .validate()
        };
        assert_eq!(
            parse(r#"{"retry": {"base_ms": 0}}"#),
            Err(ConfigError::Zero {
                field: "retry.base_ms"
            })
        );
        assert_eq!(
            parse(r#"{"watchdog": {"record_budget_ms": 0}}"#),
            Err(ConfigError::Zero {
                field: "watchdog.record_budget_ms"
            })
        );
        assert_eq!(
            parse(r#"{"watchdog": {"record_budget_ms": 86400001}}"#),
            Err(ConfigError::TooLong {
                field: "watchdog.record_budget_ms",
                max_ms: MAX_DURATION_MS
            })
        );
        assert_eq!(
            parse(r#"{"retry": {"base_ms": 500, "cap_ms": 100}}"#),
            Err(ConfigError::CapBelowBase)
        );
        for (json, field) in [
            (
                r#"{"retry": {"cap_ms": 18446744073709551615}}"#,
                "retry.cap_ms",
            ),
            (
                r#"{"commit": {"interval_ms": 18446744073709551615}}"#,
                "commit.interval_ms",
            ),
            (
                r#"{"batch": {"max_wait_ms": 18446744073709551615}}"#,
                "batch.max_wait_ms",
            ),
            (
                r#"{"shutdown": {"deadline_ms": 18446744073709551615}}"#,
                "shutdown.deadline_ms",
            ),
            (
                r#"{"commit": {"publish_timeout_ms": 86400001}}"#,
                "commit.publish_timeout_ms",
            ),
            (
                r#"{"commit": {"source_commit_timeout_ms": 86400001}}"#,
                "commit.source_commit_timeout_ms",
            ),
            (
                r#"{"readiness": {"max_blocked_ms": 86400001}}"#,
                "readiness.max_blocked_ms",
            ),
            (
                r#"{"readiness": {"max_publish_failing_ms": 86400001}}"#,
                "readiness.max_publish_failing_ms",
            ),
        ] {
            assert_eq!(
                parse(json),
                Err(ConfigError::TooLong {
                    field,
                    max_ms: MAX_DURATION_MS
                }),
                "{json}"
            );
        }
        // The bound itself is accepted.
        assert_eq!(
            parse(r#"{"retry": {"base_ms": 86400000, "cap_ms": 86400000}}"#),
            Ok(())
        );
    }
}
