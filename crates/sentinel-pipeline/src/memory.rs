//! In-memory adapters (plan 0007 §2.4): [`MemorySource`] and [`MemorySink`]. They let the whole
//! pipeline run in tests, benchmarks and `replay --dry-run` without a broker, and they record
//! exactly what was handed out, confirmed and committed.
//!
//! A shared [`Ticker`] orders events across the two: a test can check that a commit came after
//! the confirms of everything it covers.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::dead_letter::{DeadLetter, DeadLetterKind, Stage};
use crate::record::{CommitToken, InputRecord, RecordMeta};
use crate::sink::{Sink, SinkError, SinkHealth};
use crate::source::{BatchLimits, Source, SourceBatch, SourceError, SourceHealth};

/// A shared logical clock: each call to [`Ticker::tick`] returns a larger number.
#[derive(Debug, Clone, Default)]
pub struct Ticker(Arc<AtomicU64>);

impl Ticker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use = "the tick orders an event; an unused tick orders nothing"]
    pub fn tick(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

/// Makes record `n` of a generated stream.
pub type RecordGenerator = Box<dyn FnMut(u64) -> InputRecord + Send>;

enum Feed {
    Records(VecDeque<InputRecord>),
    Generated {
        next: u64,
        total: u64,
        make: RecordGenerator,
    },
}

impl fmt::Debug for Feed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Records(r) => f.debug_struct("Records").field("left", &r.len()).finish(),
            Self::Generated { next, total, .. } => f
                .debug_struct("Generated")
                .field("next", next)
                .field("total", total)
                .finish(),
        }
    }
}

/// A finite source over records held in memory, or generated on demand (so a million-record
/// test holds none of them).
///
/// Its commit token is `CommitToken::Memory(n)`: the number of records handed out when the batch
/// was cut. Commits must strictly increase; a repeated or backward commit is refused with
/// [`SourceError::InvalidToken`], so a double commit fails loudly.
#[derive(Debug)]
pub struct MemorySource {
    feed: Feed,
    emitted: u64,
    committed: Vec<u64>,
    commit_ticks: Vec<u64>,
    commit_attempts: u64,
    fail_commit_at: BTreeSet<u64>,
    max_uncommitted: u64,
    stopped: bool,
    ticker: Option<Ticker>,
}

/// splitmix64: a fixed, seedable sequence for shuffles. Not for anything secret.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl MemorySource {
    fn with_feed(feed: Feed) -> Self {
        Self {
            feed,
            emitted: 0,
            committed: Vec::new(),
            commit_ticks: Vec::new(),
            commit_attempts: 0,
            fail_commit_at: BTreeSet::new(),
            max_uncommitted: 0,
            stopped: false,
            ticker: None,
        }
    }

    #[must_use]
    pub fn from_records(records: Vec<InputRecord>) -> Self {
        Self::with_feed(Feed::Records(records.into()))
    }

    /// One record per body, each with `meta`.
    #[must_use]
    pub fn from_bodies(bodies: Vec<Vec<u8>>, meta: &RecordMeta) -> Self {
        Self::from_records(
            bodies
                .into_iter()
                .map(|body| InputRecord::new(body).with_meta(meta.clone()))
                .collect(),
        )
    }

    /// One record per non-empty line of NDJSON text (a `raw.ndjson` file's bytes).
    #[must_use]
    pub fn from_ndjson(text: &[u8], meta: &RecordMeta) -> Self {
        let bodies = text
            .split(|b| *b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter(|line| !line.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        Self::from_bodies(bodies, meta)
    }

    /// `total` records made by `make(offset)` as they are read.
    #[must_use]
    pub fn generated(total: u64, make: RecordGenerator) -> Self {
        Self::with_feed(Feed::Generated {
            next: 0,
            total,
            make,
        })
    }

    /// Repeat every `every`-th held record right after itself (redelivery). No effect on a
    /// generated source.
    #[must_use]
    pub fn with_duplicates(mut self, every: NonZeroUsize) -> Self {
        if let Feed::Records(records) = &mut self.feed {
            let mut out = VecDeque::with_capacity(records.len() + records.len() / every);
            for (i, record) in records.drain(..).enumerate() {
                if i % every == 0 {
                    out.push_back(record.clone());
                }
                out.push_back(record);
            }
            *records = out;
        }
        self
    }

    /// Shuffle the held records with a fixed seed. No effect on a generated source.
    #[must_use]
    pub fn shuffled(mut self, seed: u64) -> Self {
        if let Feed::Records(records) = &mut self.feed {
            let slice = records.make_contiguous();
            let mut state = seed;
            for i in (1..slice.len()).rev() {
                let bound = u64::try_from(i + 1).unwrap_or(u64::MAX);
                let j = usize::try_from(splitmix64(&mut state) % bound).unwrap_or(0);
                slice.swap(i, j);
            }
        }
        self
    }

    /// Refuse commit attempts with these zero-based attempt numbers (crash tests).
    #[must_use]
    pub fn fail_commit_at(mut self, attempts: impl IntoIterator<Item = u64>) -> Self {
        self.fail_commit_at.extend(attempts);
        self
    }

    /// Stamp each successful commit with `ticker`.
    #[must_use]
    pub fn with_ticker(mut self, ticker: Ticker) -> Self {
        self.ticker = Some(ticker);
        self
    }

    /// Records handed out.
    #[must_use]
    pub fn emitted(&self) -> u64 {
        self.emitted
    }

    /// Successful commit tokens, in order.
    #[must_use]
    pub fn committed(&self) -> &[u64] {
        &self.committed
    }

    /// The ticker value of each successful commit, parallel to [`MemorySource::committed`].
    #[must_use]
    pub fn commit_ticks(&self) -> &[u64] {
        &self.commit_ticks
    }

    /// Records committed: every offset below this.
    #[must_use]
    pub fn committed_end(&self) -> u64 {
        self.committed.last().copied().unwrap_or(0)
    }

    /// Commit calls, failed ones included.
    #[must_use]
    pub fn commit_attempts(&self) -> u64 {
        self.commit_attempts
    }

    /// The most records handed out and not yet committed at any read.
    #[must_use]
    pub fn max_uncommitted(&self) -> u64 {
        self.max_uncommitted
    }

    fn take(&mut self, max: usize) -> Vec<InputRecord> {
        match &mut self.feed {
            Feed::Records(records) => {
                let n = max.min(records.len());
                records.drain(..n).collect()
            }
            Feed::Generated { next, total, make } => {
                let left = usize::try_from(*total - *next).unwrap_or(usize::MAX);
                let n = max.min(left);
                let mut out = Vec::with_capacity(n);
                for _ in 0..n {
                    out.push(make(*next));
                    *next += 1;
                }
                out
            }
        }
    }
}

// The in-memory source never waits, so the trait methods hand back ready futures and the
// work lives in these synchronous helpers.
impl MemorySource {
    fn next_batch_now(&mut self, limits: BatchLimits) -> Option<SourceBatch> {
        if self.stopped {
            return None;
        }
        let records = self.take(limits.max_records.get());
        if records.is_empty() {
            return None;
        }
        self.emitted += records.len() as u64;
        self.max_uncommitted = self
            .max_uncommitted
            .max(self.emitted - self.committed_end());
        Some(SourceBatch {
            records,
            commit: CommitToken::Memory(self.emitted),
        })
    }

    fn commit_now(&mut self, token: &CommitToken) -> Result<(), SourceError> {
        let attempt = self.commit_attempts;
        self.commit_attempts += 1;
        if self.fail_commit_at.contains(&attempt) {
            return Err(SourceError::CommitRejected { attempt });
        }
        match token {
            &CommitToken::Memory(end) if end > self.committed_end() && end <= self.emitted => {
                self.committed.push(end);
                if let Some(t) = &self.ticker {
                    self.commit_ticks.push(t.tick());
                }
                Ok(())
            }
            _ => Err(SourceError::InvalidToken),
        }
    }
}

impl Source for MemorySource {
    fn next_batch(
        &mut self,
        limits: BatchLimits,
    ) -> impl Future<Output = Result<Option<SourceBatch>, SourceError>> + Send {
        std::future::ready(Ok(self.next_batch_now(limits)))
    }

    fn commit(
        &mut self,
        token: CommitToken,
    ) -> impl Future<Output = Result<(), SourceError>> + Send {
        std::future::ready(self.commit_now(&token))
    }

    fn prefix_token(&self, batch: &SourceBatch, len: usize) -> CommitToken {
        match batch.commit {
            CommitToken::Memory(end) => {
                let after = batch.records.len().saturating_sub(len) as u64;
                CommitToken::Memory(end.saturating_sub(after))
            }
            // Not one of ours: commit, which refuses foreign tokens, will say so.
            ref other => other.clone(),
        }
    }

    fn shutdown(&mut self) -> impl Future<Output = Result<(), SourceError>> + Send {
        self.stopped = true;
        std::future::ready(Ok(()))
    }

    fn health(&self) -> SourceHealth {
        let exhausted = match &self.feed {
            Feed::Records(r) => r.is_empty(),
            Feed::Generated { next, total, .. } => next >= total,
        };
        if self.stopped || exhausted {
            SourceHealth::Ended
        } else {
            SourceHealth::Connected
        }
    }
}

/// A message the sink confirmed, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed<M> {
    pub tick: u64,
    pub message: M,
}

/// A dead letter the sink confirmed: what a DLX publish carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedDeadLetter {
    pub tick: u64,
    pub kind: DeadLetterKind,
    pub stage: Stage,
    pub reason: String,
    pub record: InputRecord,
}

/// A sink that keeps what it is given. It can fail chosen attempts, be slow, or confirm late.
///
/// Attempts are counted across both publish methods, from zero. An item is *delivered* as soon
/// as a call starts and *confirmed* only when the call returns `Ok`; a call dropped by a timeout
/// delivers without confirming, like a broker whose confirm is late.
#[derive(Debug)]
pub struct MemorySink<M> {
    delivered: u64,
    confirmed: Vec<Confirmed<M>>,
    dead_letters: Vec<ConfirmedDeadLetter>,
    attempts: u64,
    fail_at: BTreeSet<u64>,
    stall_at: BTreeSet<u64>,
    stall: Duration,
    delay: Duration,
    max_reason_bytes: Option<usize>,
    ticker: Ticker,
}

impl<M> Default for MemorySink<M> {
    fn default() -> Self {
        Self {
            delivered: 0,
            confirmed: Vec::new(),
            dead_letters: Vec::new(),
            attempts: 0,
            fail_at: BTreeSet::new(),
            stall_at: BTreeSet::new(),
            stall: Duration::ZERO,
            delay: Duration::ZERO,
            max_reason_bytes: None,
            ticker: Ticker::new(),
        }
    }
}

impl<M> MemorySink<M> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stamp confirms with `ticker` (share it with the source).
    #[must_use]
    pub fn with_ticker(mut self, ticker: Ticker) -> Self {
        self.ticker = ticker;
        self
    }

    /// Fail these attempts with [`SinkError::Rejected`].
    #[must_use]
    pub fn fail_at(mut self, attempts: impl IntoIterator<Item = u64>) -> Self {
        self.fail_at.extend(attempts);
        self
    }

    /// Hold the confirm of these attempts for `stall` (a late confirm).
    #[must_use]
    pub fn stall_at(mut self, attempts: impl IntoIterator<Item = u64>, stall: Duration) -> Self {
        self.stall_at.extend(attempts);
        self.stall = stall;
        self
    }

    /// Refuse, permanently, a dead letter whose reason text is longer than `max` bytes (a
    /// header that does not fit a frame): [`SinkError::Unpublishable`].
    #[must_use]
    pub fn with_max_reason_bytes(mut self, max: usize) -> Self {
        self.max_reason_bytes = Some(max);
        self
    }

    /// Wait `delay` in every call (a slow sink).
    #[must_use]
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Confirmed messages, in confirm order, duplicates from retries included.
    #[must_use]
    pub fn confirmed(&self) -> &[Confirmed<M>] {
        &self.confirmed
    }

    /// Confirmed dead letters, in confirm order.
    #[must_use]
    pub fn dead_letters(&self) -> &[ConfirmedDeadLetter] {
        &self.dead_letters
    }

    /// Items handed to the sink, confirmed or not.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Publish calls, failed and stalled ones included.
    #[must_use]
    pub fn attempts(&self) -> u64 {
        self.attempts
    }

    /// Count an attempt and play its failure mode. `Ok` means confirm.
    async fn attempt(&mut self, items: usize) -> Result<(), SinkError> {
        let attempt = self.attempts;
        self.attempts += 1;
        self.delivered += items as u64;
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail_at.contains(&attempt) {
            return Err(SinkError::Rejected { attempt });
        }
        if self.stall_at.contains(&attempt) {
            tokio::time::sleep(self.stall).await;
        }
        Ok(())
    }
}

impl<M: Clone + Send + Sync + 'static> Sink for MemorySink<M> {
    type Message = M;

    async fn publish_dead_letters(&mut self, letters: &[DeadLetter]) -> Result<(), SinkError> {
        self.attempt(letters.len()).await?;
        if let Some(max) = self.max_reason_bytes
            && let Some(index) = letters.iter().position(|l| l.reason.text().len() > max)
        {
            return Err(SinkError::Unpublishable { index });
        }
        for letter in letters {
            self.dead_letters.push(ConfirmedDeadLetter {
                tick: self.ticker.tick(),
                kind: letter.kind(),
                stage: letter.stage(),
                reason: letter.reason.text(),
                record: letter.record.clone(),
            });
        }
        Ok(())
    }

    async fn publish(&mut self, messages: &[M]) -> Result<(), SinkError> {
        self.attempt(messages.len()).await?;
        for message in messages {
            self.confirmed.push(Confirmed {
                tick: self.ticker.tick(),
                message: message.clone(),
            });
        }
        Ok(())
    }

    fn health(&self) -> SinkHealth {
        SinkHealth::Connected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max: usize) -> BatchLimits {
        BatchLimits {
            max_records: NonZeroUsize::new(max).unwrap(),
            max_wait: Duration::from_millis(1),
        }
    }

    fn bodies(n: u8) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i]).collect()
    }

    async fn drain(source: &mut MemorySource, max: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(batch) = source.next_batch(limits(max)).await.unwrap() {
            out.extend(batch.records.into_iter().map(|r| r.body));
        }
        out
    }

    #[tokio::test]
    async fn batches_and_commits_in_order() {
        let mut s = MemorySource::from_bodies(bodies(5), &RecordMeta::default());
        let b1 = s.next_batch(limits(2)).await.unwrap().unwrap();
        let b2 = s.next_batch(limits(2)).await.unwrap().unwrap();
        assert_eq!(b1.commit, CommitToken::Memory(2));
        assert_eq!(b2.commit, CommitToken::Memory(4));
        assert_eq!(s.max_uncommitted(), 4);
        s.commit(b1.commit.clone()).await.unwrap();
        // A repeated or backward commit is refused: double commits fail loudly.
        assert!(matches!(
            s.commit(b1.commit).await,
            Err(SourceError::InvalidToken)
        ));
        assert!(matches!(
            s.commit(CommitToken::Memory(9)).await,
            Err(SourceError::InvalidToken)
        ));
        s.commit(b2.commit).await.unwrap();
        assert_eq!(s.committed(), [2, 4]);
        assert_eq!(s.health(), SourceHealth::Connected);
        assert_eq!(
            s.next_batch(limits(2))
                .await
                .unwrap()
                .unwrap()
                .records
                .len(),
            1
        );
        assert!(s.next_batch(limits(2)).await.unwrap().is_none());
        assert_eq!(s.health(), SourceHealth::Ended);
    }

    #[tokio::test]
    async fn prefix_tokens_commit_part_of_a_batch() {
        let mut s = MemorySource::from_bodies(bodies(10), &RecordMeta::default());
        let _ = s.next_batch(limits(4)).await.unwrap().unwrap();
        let b = s.next_batch(limits(4)).await.unwrap().unwrap();
        assert_eq!(b.commit, CommitToken::Memory(8));
        assert_eq!(s.prefix_token(&b, 4), CommitToken::Memory(8));
        assert_eq!(s.prefix_token(&b, 1), CommitToken::Memory(5));
        s.commit(s.prefix_token(&b, 1)).await.unwrap();
        s.commit(s.prefix_token(&b, 2)).await.unwrap();
        s.commit(b.commit).await.unwrap();
        assert_eq!(s.committed(), [5, 6, 8]);
    }

    #[tokio::test]
    async fn fail_commit_at_rejects_chosen_attempts() {
        let mut s =
            MemorySource::from_bodies(bodies(2), &RecordMeta::default()).fail_commit_at([0]);
        let b = s.next_batch(limits(2)).await.unwrap().unwrap();
        assert!(matches!(
            s.commit(b.commit.clone()).await,
            Err(SourceError::CommitRejected { attempt: 0 })
        ));
        s.commit(b.commit).await.unwrap();
        assert_eq!((s.committed(), s.commit_attempts()), (&[2][..], 2));
    }

    #[tokio::test]
    async fn shuffle_and_duplicates_are_deterministic() {
        let make = || {
            MemorySource::from_bodies(bodies(20), &RecordMeta::default())
                .with_duplicates(NonZeroUsize::new(1).unwrap())
                .shuffled(7)
        };
        let a = drain(&mut make(), 3).await;
        let b = drain(&mut make(), 7).await;
        assert_eq!(a, b);
        assert_eq!(a.len(), 40);
        assert_ne!(a, {
            let mut sorted = a.clone();
            sorted.sort();
            sorted
        });
        let mut sorted = a;
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, bodies(20));
    }

    #[tokio::test]
    async fn ndjson_lines_become_records() {
        let meta = RecordMeta {
            udm_version: Some("2".to_owned()),
            ..RecordMeta::default()
        };
        let mut s = MemorySource::from_ndjson(b"{\"a\":1}\r\n\n{\"b\":2}", &meta);
        let b = s.next_batch(limits(10)).await.unwrap().unwrap();
        assert_eq!(b.records.len(), 2);
        assert_eq!(b.records[0].body, b"{\"a\":1}");
        assert_eq!(b.records[1].meta, meta);
    }

    #[tokio::test]
    async fn generated_sources_make_records_on_read() {
        let mut s =
            MemorySource::generated(5, Box::new(|i| InputRecord::new(i.to_le_bytes().to_vec())));
        assert_eq!(drain(&mut s, 2).await.len(), 5);
        assert_eq!(s.emitted(), 5);
    }

    #[tokio::test]
    async fn sink_failures_and_stalls() {
        let mut sink = MemorySink::<u8>::new()
            .fail_at([0])
            .stall_at([1], Duration::from_mins(1));
        assert!(matches!(
            sink.publish(&[1]).await,
            Err(SinkError::Rejected { attempt: 0 })
        ));
        let late = tokio::time::timeout(Duration::from_millis(10), sink.publish(&[2])).await;
        assert!(late.is_err(), "the stalled confirm is late");
        sink.publish(&[3]).await.unwrap();
        let confirmed: Vec<u8> = sink.confirmed().iter().map(|c| c.message).collect();
        assert_eq!(confirmed, [3]);
        assert_eq!((sink.delivered(), sink.attempts()), (3, 3));
    }
}
