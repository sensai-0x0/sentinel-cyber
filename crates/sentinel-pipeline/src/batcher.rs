//! The micro-batcher (plan 0007 §3.1): cut a batch at `max_records`, or `max_wait` after its
//! first record, whichever comes first.
//!
//! A network source pushes records one at a time into a bounded channel and calls
//! [`Batcher::fill`] from `Source::next_batch`. The partial batch lives in the `Batcher`, not in
//! the future, so `fill` is cancel safe: dropping it loses nothing.

use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};

use crate::source::BatchLimits;

/// A partial batch and its deadline.
#[derive(Debug)]
pub struct Batcher<T> {
    pending: Vec<T>,
    deadline: Option<Instant>,
}

impl<T> Default for Batcher<T> {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            deadline: None,
        }
    }
}

impl<T> Batcher<T> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records held for the next batch.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The next batch: `limits.max_records` items, or fewer once `limits.max_wait` has passed
    /// since the first one, or what is left when the channel closes. `None` once the channel is
    /// closed and nothing is pending. Waits without limit for a first item.
    ///
    /// Cancel safe: items received before the future is dropped stay pending.
    pub async fn fill(
        &mut self,
        rx: &mut mpsc::Receiver<T>,
        limits: BatchLimits,
    ) -> Option<Vec<T>> {
        let max = limits.max_records.get();
        loop {
            while self.pending.len() < max {
                match rx.try_recv() {
                    Ok(item) => self.push(item, limits),
                    Err(_) => break,
                }
            }
            if self.pending.len() >= max {
                return Some(self.take(max));
            }
            let received = match self.deadline {
                None => rx.recv().await,
                Some(deadline) => {
                    tokio::select! {
                        biased;
                        item = rx.recv() => item,
                        () = sleep_until(deadline) => return Some(self.take(max)),
                    }
                }
            };
            match received {
                Some(item) => self.push(item, limits),
                None if self.pending.is_empty() => return None,
                None => return Some(self.take(max)),
            }
        }
    }

    fn push(&mut self, item: T, limits: BatchLimits) {
        if self.deadline.is_none() {
            // `None` only for a `max_wait` too large to add (no valid config has one); the batch
            // is then cut by size alone.
            self.deadline = Instant::now().checked_add(limits.max_wait);
        }
        self.pending.push(item);
    }

    fn take(&mut self, max: usize) -> Vec<T> {
        self.deadline = None;
        std::mem::replace(&mut self.pending, Vec::with_capacity(max))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::*;

    fn limits(max: usize, wait_ms: u64) -> BatchLimits {
        BatchLimits {
            max_records: NonZeroUsize::new(max).unwrap(),
            max_wait: Duration::from_millis(wait_ms),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cuts_at_max_records_without_waiting() {
        let (tx, mut rx) = mpsc::channel(16);
        for i in 0..10 {
            tx.send(i).await.unwrap();
        }
        let mut b = Batcher::new();
        let start = Instant::now();
        assert_eq!(
            b.fill(&mut rx, limits(4, 1_000)).await.unwrap(),
            [0, 1, 2, 3]
        );
        assert_eq!(
            b.fill(&mut rx, limits(4, 1_000)).await.unwrap(),
            [4, 5, 6, 7]
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn cuts_at_max_wait_after_the_first_record() {
        let (tx, mut rx) = mpsc::channel(16);
        let producer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tx.send(1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            tx.send(2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(3).await.unwrap();
        });
        let mut b = Batcher::new();
        let start = Instant::now();
        // The wait for a first record is unlimited; the 20 ms window opens at 500 ms.
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await.unwrap(), [1, 2]);
        assert_eq!(start.elapsed(), Duration::from_millis(520));
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await.unwrap(), [3]);
        producer.await.unwrap();
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn closed_channel_flushes_what_is_pending() {
        let (tx, mut rx) = mpsc::channel(16);
        tx.send(1).await.unwrap();
        drop(tx);
        let mut b = Batcher::new();
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await.unwrap(), [1]);
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_fill_loses_nothing() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut b = Batcher::new();
        tx.send(1).await.unwrap();
        tx.send(2).await.unwrap();
        // Cancel while the batch is open and waiting for its deadline.
        let cancelled =
            tokio::time::timeout(Duration::from_millis(5), b.fill(&mut rx, limits(100, 20))).await;
        assert!(cancelled.is_err());
        assert_eq!(b.pending(), 2);
        tx.send(3).await.unwrap();
        // The deadline still counts from the first record.
        let start = Instant::now();
        assert_eq!(b.fill(&mut rx, limits(100, 20)).await.unwrap(), [1, 2, 3]);
        assert_eq!(start.elapsed(), Duration::from_millis(15));
    }

    proptest! {
        /// Whatever the batch size, batches never exceed it and keep every item in order.
        #[test]
        fn batches_partition_the_input(n in 0usize..300, max in 1usize..64) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(n.max(1));
                for i in 0..n {
                    tx.send(i).await.unwrap();
                }
                drop(tx);
                let mut b = Batcher::new();
                let mut seen = Vec::new();
                while let Some(batch) = b.fill(&mut rx, limits(max, 20)).await {
                    prop_assert!(!batch.is_empty() && batch.len() <= max);
                    seen.extend(batch);
                }
                prop_assert_eq!(seen, (0..n).collect::<Vec<_>>());
                Ok(())
            })?;
        }
    }
}
