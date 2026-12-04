//! The liveness watchdog (security review of plan 0007 P1, H1).
//!
//! A worker cannot be cancelled in the middle of a record: a hung record would hold its batch,
//! the in-order merge could not release anything after it, the in-flight window would fill, and
//! nothing would commit. So each worker publishes, in an atomic, when its current record
//! started, and the merge publishes how long it has waited for its head batch. A supervisor task
//! checks them; past the per-record budget it ends the run with a [`Stall`].
//!
//! Lock-free: the per-record cost is one clock read and one relaxed store.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Why the watchdog stopped the run. Content-free: a worker index, a sequence number and times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stall {
    /// A worker has been inside one record for longer than the budget.
    Record { worker: usize, elapsed_ms: u64 },
    /// The merge has waited longer than the budget for batch `seq` while later batches were
    /// ready, and no worker holds that batch: it was lost.
    MergeHead { seq: u64, elapsed_ms: u64 },
}

impl fmt::Display for Stall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record { worker, elapsed_ms } => {
                write!(f, "worker {worker} spent {elapsed_ms} ms in one record")
            }
            Self::MergeHead { seq, elapsed_ms } => {
                write!(f, "batch {seq} missing from the merge for {elapsed_ms} ms")
            }
        }
    }
}

/// "Not set" for an instant slot.
const NONE: u64 = 0;
/// "No batch" for a worker's sequence slot.
const NO_SEQ: u64 = u64::MAX;

#[derive(Debug)]
struct WorkerSlot {
    /// When the current record started: nanoseconds since `base`, plus one. [`NONE`]: idle.
    record_since: AtomicU64,
    /// The batch the worker holds, from receipt until it is handed to the merge.
    seq: AtomicU64,
}

/// Shared progress markers.
#[derive(Debug)]
pub(crate) struct Watch {
    base: Instant,
    workers: Box<[WorkerSlot]>,
    merge_head: AtomicU64,
    /// When the merge started waiting for `merge_head` with later batches ready.
    merge_waiting_since: AtomicU64,
}

impl Watch {
    pub(crate) fn new(workers: usize) -> Self {
        Self {
            base: Instant::now(),
            workers: (0..workers)
                .map(|_| WorkerSlot {
                    record_since: AtomicU64::new(NONE),
                    seq: AtomicU64::new(NO_SEQ),
                })
                .collect(),
            merge_head: AtomicU64::new(0),
            merge_waiting_since: AtomicU64::new(NONE),
        }
    }

    /// Now, as a slot value: never [`NONE`].
    fn now(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    /// Worker `worker` took batch `seq`.
    pub(crate) fn batch_taken(&self, worker: usize, seq: u64) {
        if let Some(slot) = self.workers.get(worker) {
            slot.seq.store(seq, Ordering::Relaxed);
        }
    }

    /// Worker `worker` starts a record.
    pub(crate) fn record_started(&self, worker: usize) {
        if let Some(slot) = self.workers.get(worker) {
            slot.record_since.store(self.now(), Ordering::Relaxed);
        }
    }

    /// Worker `worker` finished its batch's records (it may still wait to hand the batch on).
    pub(crate) fn records_done(&self, worker: usize) {
        if let Some(slot) = self.workers.get(worker) {
            slot.record_since.store(NONE, Ordering::Relaxed);
        }
    }

    /// Worker `worker` handed its batch to the merge (or gave up).
    pub(crate) fn batch_handed_on(&self, worker: usize) {
        if let Some(slot) = self.workers.get(worker) {
            slot.record_since.store(NONE, Ordering::Relaxed);
            slot.seq.store(NO_SEQ, Ordering::Relaxed);
        }
    }

    /// The merge's state: it next releases `head`, and `waiting` says whether later batches are
    /// held for it. The clock restarts whenever the head moves.
    pub(crate) fn merge_state(&self, head: u64, waiting: bool) {
        let previous = self.merge_head.swap(head, Ordering::Relaxed);
        if !waiting {
            self.merge_waiting_since.store(NONE, Ordering::Relaxed);
        } else if previous != head || self.merge_waiting_since.load(Ordering::Relaxed) == NONE {
            self.merge_waiting_since
                .store(self.now(), Ordering::Relaxed);
        }
    }

    /// The first stall over `budget`, if any.
    pub(crate) fn check(&self, budget: Duration) -> Option<Stall> {
        self.check_at(self.now(), budget)
    }

    fn check_at(&self, now: u64, budget: Duration) -> Option<Stall> {
        let budget = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        let over = |since: u64| {
            let elapsed = now.saturating_sub(since);
            (since != NONE && elapsed > budget).then_some(elapsed / 1_000_000)
        };
        for (worker, slot) in self.workers.iter().enumerate() {
            if let Some(elapsed_ms) = over(slot.record_since.load(Ordering::Relaxed)) {
                return Some(Stall::Record { worker, elapsed_ms });
            }
        }
        let head = self.merge_head.load(Ordering::Relaxed);
        let in_progress = self
            .workers
            .iter()
            .any(|slot| slot.seq.load(Ordering::Relaxed) == head);
        match over(self.merge_waiting_since.load(Ordering::Relaxed)) {
            Some(elapsed_ms) if !in_progress => Some(Stall::MergeHead {
                seq: head,
                elapsed_ms,
            }),
            _ => None,
        }
    }
}

/// Wait until [`Watch::check`] finds a stall, checking a few times per budget.
pub(crate) async fn watch(watch: &Watch, budget: Duration) -> Stall {
    let period = (budget / 4).clamp(Duration::from_millis(1), Duration::from_secs(1));
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(stall) = watch.check(budget) {
            return stall;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const BUDGET: Duration = Duration::from_millis(100);

    /// `ms` after the base, as a slot value.
    const fn t(ms: u64) -> u64 {
        ms * MS + 1
    }

    /// Set an instant slot to `ms` after the base.
    fn at(slot: &AtomicU64, ms: u64) {
        slot.store(t(ms), Ordering::Relaxed);
    }

    #[test]
    fn idle_workers_and_a_flowing_merge_never_stall() {
        let w = Watch::new(2);
        w.merge_state(5, false);
        assert_eq!(w.check_at(t(1_000_000), BUDGET), None);
    }

    #[test]
    fn a_record_over_budget_stalls_and_one_within_does_not() {
        let w = Watch::new(3);
        w.batch_taken(1, 7);
        at(&w.workers[1].record_since, 1_000);
        assert_eq!(w.check_at(t(1_050), BUDGET), None);
        assert_eq!(
            w.check_at(t(1_200), BUDGET),
            Some(Stall::Record {
                worker: 1,
                elapsed_ms: 200
            })
        );
        // Back-pressure after the records is not a hang.
        w.records_done(1);
        assert_eq!(w.check_at(t(9_000), BUDGET), None);
        w.batch_handed_on(1);
        assert_eq!(w.workers[1].seq.load(Ordering::Relaxed), NO_SEQ);
    }

    #[test]
    fn a_lost_head_batch_stalls_the_merge_but_one_in_progress_does_not() {
        let w = Watch::new(2);
        w.merge_state(4, true);
        at(&w.merge_waiting_since, 1_000);
        // A worker holds batch 4 and is working through it, record by record within budget.
        w.batch_taken(0, 4);
        assert_eq!(w.check_at(t(5_000), BUDGET), None);
        // Nobody holds it: it was lost.
        w.batch_handed_on(0);
        assert_eq!(
            w.check_at(t(5_000), BUDGET),
            Some(Stall::MergeHead {
                seq: 4,
                elapsed_ms: 4_000
            })
        );
        // The head moves: the clock restarts (at the real `now()`, milliseconds after `base`).
        w.merge_state(5, true);
        assert!(w.merge_waiting_since.load(Ordering::Relaxed) < 1_000 * MS);
        w.merge_state(5, false);
        assert_eq!(w.check_at(u64::MAX, BUDGET), None);
    }

    #[test]
    fn stalls_print_no_content() {
        let s = Stall::Record {
            worker: 1,
            elapsed_ms: 250,
        };
        assert_eq!(s.to_string(), "worker 1 spent 250 ms in one record");
        let s = Stall::MergeHead {
            seq: 9,
            elapsed_ms: 300,
        };
        assert_eq!(s.to_string(), "batch 9 missing from the merge for 300 ms");
    }
}
