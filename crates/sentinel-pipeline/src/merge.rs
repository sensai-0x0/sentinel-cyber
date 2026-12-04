//! The in-order merge (plan 0007 §3.2): workers finish batches in any order; the merge hands
//! them on in source order. Pure.
//!
//! Its buffer is bounded by the pipeline's in-flight window (a semaphore taken at dispatch and
//! released only when the merge hands a batch on), not by this type.

use std::collections::BTreeMap;

/// A batch the merge cannot accept. Either is a pipeline bug, never data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MergeError {
    #[error("batch {seq} arrived twice")]
    Duplicate { seq: u64 },
    #[error("batch {seq} arrived after batch {next} was expected")]
    Stale { seq: u64, next: u64 },
}

/// Batches keyed by sequence number, released from `0` upwards without gaps.
#[derive(Debug)]
pub struct InOrder<T> {
    next: u64,
    pending: BTreeMap<u64, T>,
}

impl<T> Default for InOrder<T> {
    fn default() -> Self {
        Self {
            next: 0,
            pending: BTreeMap::new(),
        }
    }
}

impl<T> InOrder<T> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The sequence number released next.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next
    }

    /// Batches held, waiting for an earlier one.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    pub fn push(&mut self, seq: u64, item: T) -> Result<(), MergeError> {
        if seq < self.next {
            return Err(MergeError::Stale {
                seq,
                next: self.next,
            });
        }
        if self.pending.contains_key(&seq) {
            return Err(MergeError::Duplicate { seq });
        }
        self.pending.insert(seq, item);
        Ok(())
    }

    /// The next batch in sequence, if it has arrived.
    pub fn pop(&mut self) -> Option<T> {
        let item = self.pending.remove(&self.next)?;
        self.next += 1;
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn holds_until_the_gap_fills() {
        let mut m = InOrder::new();
        m.push(1, 'b').unwrap();
        m.push(2, 'c').unwrap();
        assert_eq!(m.pop(), None);
        m.push(0, 'a').unwrap();
        assert_eq!(
            [m.pop(), m.pop(), m.pop(), m.pop()],
            [Some('a'), Some('b'), Some('c'), None]
        );
        assert_eq!(m.next_seq(), 3);
    }

    #[test]
    fn rejects_duplicates_and_stale_batches() {
        let mut m = InOrder::new();
        m.push(0, ()).unwrap();
        m.push(1, ()).unwrap();
        assert_eq!(m.push(1, ()), Err(MergeError::Duplicate { seq: 1 }));
        m.pop();
        assert_eq!(m.push(0, ()), Err(MergeError::Stale { seq: 0, next: 1 }));
    }

    proptest! {
        /// Any arrival order comes out in sequence, interleaving pushes and pops.
        #[test]
        fn any_permutation_comes_out_in_order(order in Just((0u64..200).collect::<Vec<_>>()).prop_shuffle()) {
            let mut m = InOrder::new();
            let mut out = Vec::new();
            for seq in order {
                m.push(seq, seq).unwrap();
                while let Some(x) = m.pop() {
                    out.push(x);
                }
            }
            prop_assert_eq!(out, (0..200).collect::<Vec<_>>());
            prop_assert_eq!(m.pending(), 0);
        }
    }
}
