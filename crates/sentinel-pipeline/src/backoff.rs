//! Exponential backoff with full jitter (plan 0007 §5.4): attempt `n` waits a uniform-ish
//! random time in `[0, min(cap, base × 2ⁿ)]`. Jitter comes from `RandomState`, so no RNG crate.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use serde::Deserialize;

/// Backoff settings. Defaults: base 100 ms, cap 30 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BackoffConfig {
    pub base_ms: u64,
    pub cap_ms: u64,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            base_ms: 100,
            cap_ms: 30_000,
        }
    }
}

/// Retry delays for one operation. [`Backoff::reset`] after a success.
#[derive(Debug, Clone)]
pub struct Backoff {
    config: BackoffConfig,
    attempt: u32,
    random: RandomState,
}

impl Backoff {
    #[must_use]
    pub fn new(config: BackoffConfig) -> Self {
        Self {
            config,
            attempt: 0,
            random: RandomState::new(),
        }
    }

    /// Failures since the last reset.
    #[must_use]
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// The upper bound for the next delay: `min(cap, base × 2^attempt)`.
    #[must_use]
    pub fn ceiling(&self) -> Duration {
        let factor = 1u64.checked_shl(self.attempt.min(63)).unwrap_or(u64::MAX);
        Duration::from_millis(
            self.config
                .base_ms
                .saturating_mul(factor)
                .min(self.config.cap_ms),
        )
    }

    /// The delay before the next retry; counts one more failure.
    pub fn next_delay(&mut self) -> Duration {
        let ceiling = self.ceiling();
        let mut hasher = self.random.build_hasher();
        hasher.write_u32(self.attempt);
        let draw = hasher.finish();
        self.attempt = self.attempt.saturating_add(1);
        let ceiling_ms = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(draw % ceiling_ms.saturating_add(1))
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn ceiling_doubles_up_to_the_cap() {
        let mut b = Backoff::new(BackoffConfig::default());
        let ceilings: Vec<u128> = (0..12)
            .map(|_| {
                let c = b.ceiling().as_millis();
                b.next_delay();
                c
            })
            .collect();
        assert_eq!(
            ceilings,
            [
                100, 200, 400, 800, 1600, 3200, 6400, 12800, 25600, 30000, 30000, 30000
            ]
        );
        b.reset();
        assert_eq!(b.ceiling(), Duration::from_millis(100));
        assert_eq!(b.attempt(), 0);
    }

    #[test]
    fn delays_are_jittered() {
        let mut distinct = std::collections::BTreeSet::new();
        for _ in 0..50 {
            let mut b = Backoff::new(BackoffConfig::default());
            for _ in 0..6 {
                b.next_delay();
            }
            distinct.insert(b.next_delay());
        }
        assert!(distinct.len() > 1, "{distinct:?}");
    }

    proptest! {
        #[test]
        fn delays_stay_within_bounds(base in 0u64..10_000, cap in 0u64..100_000, attempts in 0usize..200) {
            let mut b = Backoff::new(BackoffConfig { base_ms: base, cap_ms: cap });
            for _ in 0..attempts {
                let ceiling = b.ceiling();
                prop_assert!(ceiling <= Duration::from_millis(cap));
                prop_assert!(b.next_delay() <= ceiling);
            }
        }
    }
}
