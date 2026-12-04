//! The runtime (plan 0007 §3, ADR 0009 §1–2):
//!
//! ```text
//! source task ──(2W batches, 4W in flight)──► W worker threads ──(2W)──► merge (by batch seq)
//!    ▲                                                                       │ (commit.queue_batches)
//!    └──── commit requests ◄──── epoch commit controller ──► Sink ◄──────────┘
//! ```
//!
//! - Every channel is a bounded `tokio::sync::mpsc`. A full channel blocks its sender, and the
//!   block reaches the source, which stops reading (back-pressure).
//! - A semaphore of 4W permits is taken when a batch is dispatched and released only when the
//!   merge hands it on in order, so a slow batch cannot make the merge buffer grow.
//! - A second semaphore, over bytes (in KiB), is taken at dispatch and released when the
//!   batch's epoch commits: each segment is charged its body bytes × (1 + `output_factor`), for
//!   the bodies and the outputs made from them, and the charges stay within `inflight.max_bytes`
//!   ([`crate::InflightConfig`] says exactly what that does and does not bound).
//! - The source task owns the source. It serves the commit controller's commit requests while
//!   it reads or waits, so a full pipeline never deadlocks against a pending commit.
//! - Epochs commit strictly in order: dead letters published and confirmed, messages published
//!   and confirmed, then `Source::commit` with the epoch's last token. Each step retries with
//!   backoff until it succeeds or the shutdown deadline passes; nothing later is committed
//!   while an earlier step fails.
//! - Shutdown: stop reading, drain in-flight batches through the workers, commit the last
//!   epoch. Past `shutdown.deadline_ms`, stop without committing what is left: it is redelivered.
//! - A suspect record (its last delivery) is isolated (plan 0007 §5.3): the source task splits
//!   its batch around it, waits until everything dispatched before it is committed, dispatches
//!   it alone in its own epoch, and dispatches nothing after it until it is committed.
//!   While it waits, it asks the commit controller to close the open epoch through the last
//!   batch it dispatched (a `watch` of that sequence number), so it never waits for the
//!   epoch timer.
//! - A watchdog ends the run with [`RunEnd::Stalled`] when a record runs longer than
//!   `watchdog.record_budget_ms`, or a batch goes missing from the merge that long.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tracing::{debug, info, warn};

use crate::backoff::Backoff;
use crate::classify::ClassifyPolicy;
use crate::config::{ConfigError, InflightConfig, PipelineConfig};
use crate::dead_letter::{DeadLetter, DeadLetterKind, DeadLetterReason, Stage};
use crate::health::Health;
use crate::merge::{InOrder, MergeError};
use crate::metrics::{Channel, Metrics};
use crate::record::{CommitToken, InputRecord};
use crate::sink::{Sink, SinkError};
use crate::source::{Source, SourceBatch, SourceError};
use crate::watchdog::{Stall, Watch, watch};
use crate::worker::{EventFn, decide};

/// Ask a running pipeline to shut down.
#[derive(Debug)]
pub struct ShutdownTrigger(watch::Sender<bool>);

/// The pipeline's end of [`ShutdownTrigger`].
#[derive(Debug, Clone)]
pub struct ShutdownSignal(watch::Receiver<bool>);

/// A trigger and the signal it fires.
#[must_use]
pub fn shutdown_channel() -> (ShutdownTrigger, ShutdownSignal) {
    let (tx, rx) = watch::channel(false);
    (ShutdownTrigger(tx), ShutdownSignal(rx))
}

impl ShutdownTrigger {
    /// Stop reading, drain and commit; abort after `shutdown.deadline_ms`.
    pub fn shutdown(&self) {
        self.0.send_replace(true);
    }
}

impl ShutdownSignal {
    /// A signal that never fires (finite sources, tests).
    #[must_use]
    pub fn never() -> Self {
        // With the sender gone, `fired` waits forever.
        let (_, rx) = watch::channel(false);
        Self(rx)
    }

    async fn fired(mut self) {
        if self.0.wait_for(|fired| *fired).await.is_err() {
            // The trigger was dropped without firing: nobody can shut down any more.
            std::future::pending::<()>().await;
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunEnd {
    /// The source ended and every record was committed.
    EndOfStream,
    /// Shutdown was requested and every record read was drained and committed.
    Drained,
    /// The shutdown deadline passed with records uncommitted; they will be redelivered.
    DeadlineExceeded { uncommitted_records: u64 },
    /// A pipeline bug stopped the run; nothing after the fault was committed.
    Fault(PipelineFault),
    /// The watchdog found a record (or a batch) over `watchdog.record_budget_ms`. The run
    /// drained what it could commit, then stopped; the rest is redelivered. A hung worker thread
    /// is left to the process exit.
    Stalled(Stall),
}

/// A bug in the pipeline itself, never a data problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PipelineFault {
    #[error("could not start worker thread {index}")]
    Spawn { index: usize },
    #[error("{count} worker thread(s) panicked")]
    WorkerPanicked { count: usize },
    #[error(transparent)]
    Merge(#[from] MergeError),
    #[error("input ended with batch {next} missing")]
    MergeGap { next: u64 },
    #[error("the source task stopped before a commit")]
    SourceGone,
    /// The sink refused an item permanently and it has no smaller fallback: a message, or a
    /// dead letter already reduced to the `unpublishable` kind. Nothing from its epoch on is
    /// committed, so the source redelivers it (and the broker dead-letters it at its limit).
    #[error("the sink can never publish an item, and it has no fallback")]
    Unpublishable,
}

/// What a run gives back: the source and sink (to inspect, or to close) and how it ended.
#[derive(Debug)]
pub struct RunReport<S, K> {
    pub source: S,
    pub sink: K,
    pub end: RunEnd,
}

/// The configured pipeline: source → workers running `F` → merge → epoch commits → sink.
pub struct Pipeline<F> {
    config: PipelineConfig,
    policy: ClassifyPolicy,
    event_fn: Arc<F>,
    metrics: Arc<Metrics>,
    health: Arc<Health>,
}

impl<F> fmt::Debug for Pipeline<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pipeline")
            .field("config", &self.config)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    Draining,
    Abort,
}

/// Part of a source batch, dispatched as one unit. A suspect record is a segment of its own
/// (plan 0007 §5.3).
struct Segment {
    records: Vec<InputRecord>,
    /// The records' charge: body bytes × (1 + `output_factor`).
    bytes: u64,
    token: CommitToken,
    /// A suspect, alone: everything dispatched before it is committed before it is dispatched,
    /// and nothing after it is dispatched until it is committed.
    isolated: bool,
    /// Close the epoch right after this segment: it is a suspect, or the one just before it.
    close_after: bool,
}

/// Split `batch` around its suspect records, and wherever the next record would take a segment's
/// charge ([`InflightConfig::charge`]) over the whole in-flight budget, so no segment of more
/// than one record exceeds the budget. Without a cut (the common case) the batch is a single segment, with no copy.
fn segments<S: Source>(
    source: &S,
    policy: &ClassifyPolicy,
    inflight: &InflightConfig,
    batch: SourceBatch,
    out: &mut VecDeque<Segment>,
) {
    let n = batch.records.len();
    let max_bytes = inflight.max_bytes;
    // (end, isolated, charge) of each segment but the last.
    let mut cuts: Vec<(usize, bool, u64)> = Vec::new();
    let mut start = 0;
    let mut bytes = 0u64;
    for (i, record) in batch.records.iter().enumerate() {
        let len = inflight.charge(record.body.len() as u64);
        if policy.is_suspect(&record.meta) {
            if i > start {
                cuts.push((i, false, bytes));
            }
            cuts.push((i + 1, true, len));
            start = i + 1;
            bytes = 0;
            continue;
        }
        if i > start && bytes.saturating_add(len) > max_bytes {
            cuts.push((i, false, bytes));
            start = i;
            bytes = 0;
        }
        bytes = bytes.saturating_add(len);
    }
    if cuts.is_empty() {
        out.push_back(Segment {
            bytes,
            records: batch.records,
            token: batch.commit,
            isolated: false,
            close_after: false,
        });
        return;
    }
    if start < n {
        cuts.push((n, false, bytes));
    }
    let tokens: Vec<CommitToken> = cuts
        .iter()
        .map(|(end, _, _)| {
            if *end == n {
                batch.commit.clone()
            } else {
                source.prefix_token(&batch, *end)
            }
        })
        .collect();
    let mut records = batch.records.into_iter();
    let mut taken = 0;
    for (k, ((end, isolated, bytes), token)) in cuts.iter().zip(tokens).enumerate() {
        let before_suspect = cuts.get(k + 1).is_some_and(|(_, next, _)| *next);
        out.push_back(Segment {
            records: records.by_ref().take(end - taken).collect(),
            bytes: *bytes,
            token,
            isolated: *isolated,
            close_after: *isolated || before_suspect,
        });
        taken = *end;
    }
}

/// A share of the in-flight byte budget, in KiB permits. Dropping it gives the bytes back.
struct Bytes {
    bytes: u64,
    _permit: OwnedSemaphorePermit,
}

/// The byte budget as a semaphore of KiB permits (so a `u32` acquire covers a large batch).
struct ByteBudget {
    semaphore: Arc<Semaphore>,
    permits: u32,
}

impl ByteBudget {
    fn new(max_bytes: u64) -> Self {
        let permits = u32::try_from(max_bytes / 1024)
            .unwrap_or(u32::MAX)
            .clamp(1, u32::try_from(Semaphore::MAX_PERMITS).unwrap_or(u32::MAX));
        Self {
            semaphore: Arc::new(Semaphore::new(permits as usize)),
            permits,
        }
    }

    /// Permits for `bytes`, rounded up, and never more than the whole budget. Segments are cut
    /// to fit the budget ([`segments`]), so only rounding (a segment within 1 KiB of the whole
    /// budget) meets the cap; it then goes through alone rather than deadlock.
    fn permits_for(&self, bytes: u64) -> u32 {
        u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .min(self.permits)
    }
}

struct Dispatched {
    seq: u64,
    records: Vec<InputRecord>,
    token: CommitToken,
    permit: OwnedSemaphorePermit,
    bytes: Bytes,
    isolated: bool,
    close_after: bool,
}

struct Processed<O> {
    seq: u64,
    records: u64,
    outputs: Vec<O>,
    dead_letters: Vec<DeadLetter>,
    token: CommitToken,
    permit: Option<OwnedSemaphorePermit>,
    bytes: Bytes,
    isolated: bool,
    close_after: bool,
}

struct CommitRequest {
    token: CommitToken,
    /// The sequence number of the epoch's last batch: once this commit succeeds, every batch
    /// up to it is committed.
    through: u64,
    reply: oneshot::Sender<Result<(), SourceError>>,
}

/// Wait until the run is aborted. Never returns otherwise.
async fn aborted(phase: &mut watch::Receiver<Phase>) {
    if phase.wait_for(|p| *p == Phase::Abort).await.is_err() {
        std::future::pending::<()>().await;
    }
}

impl<F: EventFn> Pipeline<F> {
    pub fn new(
        config: PipelineConfig,
        policy: ClassifyPolicy,
        event_fn: F,
    ) -> Result<Self, ConfigError> {
        config.validate_with(&policy)?;
        Ok(Self {
            config,
            policy,
            event_fn: Arc::new(event_fn),
            metrics: Arc::new(Metrics::default()),
            health: Arc::new(Health::default()),
        })
    }

    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }

    #[must_use]
    pub fn health(&self) -> Arc<Health> {
        Arc::clone(&self.health)
    }

    /// Run until the source ends or `shutdown` fires, then drain and commit.
    pub async fn run<S, K>(self, source: S, sink: K, shutdown: ShutdownSignal) -> RunReport<S, K>
    where
        S: Source,
        K: Sink<Message = F::Output>,
    {
        let workers = self.config.worker_count().get();
        let (dispatch_tx, dispatch_rx) = mpsc::channel::<Dispatched>(2 * workers);
        let (processed_tx, processed_rx) = mpsc::channel::<Processed<F::Output>>(2 * workers);
        let (ordered_tx, ordered_rx) =
            mpsc::channel::<Processed<F::Output>>(self.config.commit.queue_batches.get());
        let (commit_tx, commit_rx) = mpsc::channel::<CommitRequest>(1);
        let (phase_tx, phase_rx) = watch::channel(Phase::Running);
        // Held here, not by the source task, so the controller never sees it close mid-run.
        let (flush_tx, flush_rx) = watch::channel::<Option<u64>>(None);
        let window = Arc::new(Semaphore::new(4 * workers));
        let budget = ByteBudget::new(self.config.inflight.max_bytes);
        let progress = Arc::new(Watch::new(workers));

        let handles = match self.spawn_workers(workers, dispatch_rx, processed_tx, &progress) {
            Ok(handles) => handles,
            Err(fault) => {
                return RunReport {
                    source,
                    sink,
                    end: RunEnd::Fault(fault),
                };
            }
        };

        let source_task = SourceTask {
            config: &self.config,
            policy: &self.policy,
            metrics: &self.metrics,
            health: &self.health,
            window,
            budget,
            phase: phase_rx.clone(),
            flush: &flush_tx,
        }
        .run(source, dispatch_tx, commit_rx);
        let merge_task = merge(
            processed_rx,
            ordered_tx,
            phase_rx.clone(),
            &self.metrics,
            &progress,
        );
        let commit_task = CommitController {
            config: &self.config,
            metrics: &self.metrics,
            health: &self.health,
            phase: phase_rx,
            flush: flush_rx,
        }
        .run(sink, ordered_rx, commit_tx);

        let stalled: OnceLock<Stall> = OnceLock::new();
        let supervisor = self.supervise(shutdown, &progress, &phase_tx, &stalled);
        let main = async { tokio::join!(source_task, merge_task, commit_task) };
        let (source, merged, (sink, committed)) = tokio::select! {
            out = main => out,
            never = supervisor => match never {},
        };

        let phase = *phase_tx.borrow();
        // After an abort a worker may be stuck in a record (a hang is not a panic); joining it
        // would defeat the deadline, so only the threads that already ended are joined, and the
        // rest are left to the process exit. A worker that died still counts (re-review L-a).
        let panicked = join_workers(handles, phase == Phase::Abort).await;
        let uncommitted = self.metrics.uncommitted_records();
        let end = if let Err(fault) = merged.and(committed) {
            RunEnd::Fault(fault)
        } else if panicked > 0 {
            RunEnd::Fault(PipelineFault::WorkerPanicked { count: panicked })
        } else if let Some(stall) = stalled.get() {
            RunEnd::Stalled(*stall)
        } else if phase == Phase::Abort && uncommitted > 0 {
            RunEnd::DeadlineExceeded {
                uncommitted_records: uncommitted,
            }
        } else if phase == Phase::Running {
            RunEnd::EndOfStream
        } else {
            RunEnd::Drained
        };
        info!(
            committed_records = self.metrics.committed_records(),
            uncommitted_records = uncommitted,
            end = ?end,
            "pipeline stopped"
        );
        RunReport { source, sink, end }
    }

    /// Start the worker threads. They share the dispatch receiver; each holds a sender to the
    /// merge, so the merge's input closes when the last worker stops.
    fn spawn_workers(
        &self,
        workers: usize,
        dispatch_rx: mpsc::Receiver<Dispatched>,
        processed_tx: mpsc::Sender<Processed<F::Output>>,
        progress: &Arc<Watch>,
    ) -> Result<Vec<JoinHandle<()>>, PipelineFault> {
        let dispatch_rx = Arc::new(Mutex::new(dispatch_rx));
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let worker = Worker {
                index,
                event_fn: Arc::clone(&self.event_fn),
                policy: self.policy,
                rx: Arc::clone(&dispatch_rx),
                tx: processed_tx.clone(),
                metrics: Arc::clone(&self.metrics),
                watch: Arc::clone(progress),
            };
            std::thread::Builder::new()
                .name(format!("sentinel-worker-{index}"))
                .spawn(move || worker.run())
                .map(|handle| handles.push(handle))
                .map_err(|_| PipelineFault::Spawn { index })?;
        }
        // Only the workers may hold a sender, or the merge would never see its input end.
        drop(processed_tx);
        Ok(handles)
    }

    /// Wait for a shutdown request or a stall (recorded in `stalled`), then drain; past the
    /// shutdown deadline, abort. Never returns: the run ends when its tasks do.
    async fn supervise(
        &self,
        shutdown: ShutdownSignal,
        progress: &Watch,
        phase_tx: &watch::Sender<Phase>,
        stalled: &OnceLock<Stall>,
    ) -> Infallible {
        let budget = Duration::from_millis(self.config.watchdog.record_budget_ms);
        tokio::select! {
            () = shutdown.fired() => info!("shutdown requested: draining"),
            stall = watch(progress, budget) => {
                warn!(
                    stall = %stall,
                    budget_ms = self.config.watchdog.record_budget_ms,
                    "watchdog: work over budget; draining, then stopping"
                );
                let _ = stalled.set(stall);
            }
        }
        self.health.set_shutting_down();
        phase_tx.send_replace(Phase::Draining);
        sleep(Duration::from_millis(self.config.shutdown.deadline_ms)).await;
        warn!(
            deadline_ms = self.config.shutdown.deadline_ms,
            "shutdown deadline passed: stopping without committing the open epoch"
        );
        phase_tx.send_replace(Phase::Abort);
        std::future::pending::<Infallible>().await
    }
}

/// Join the worker threads off the runtime (with `finished_only`, only those that have ended,
/// so the join never blocks); the number that panicked.
async fn join_workers(handles: Vec<JoinHandle<()>>, finished_only: bool) -> usize {
    let joined = tokio::task::spawn_blocking(move || {
        handles
            .into_iter()
            .filter(|handle| !finished_only || handle.is_finished())
            .map(JoinHandle::join)
            .filter(Result::is_err)
            .count()
    })
    .await;
    joined.unwrap_or(1)
}

struct Worker<F: EventFn> {
    index: usize,
    event_fn: Arc<F>,
    policy: ClassifyPolicy,
    rx: Arc<Mutex<mpsc::Receiver<Dispatched>>>,
    tx: mpsc::Sender<Processed<F::Output>>,
    metrics: Arc<Metrics>,
    watch: Arc<Watch>,
}

/// Clears a worker's watchdog slot however the worker ends, a panic included, so the watchdog
/// never takes a dead worker's lost batch for one in progress (security re-review L-a): it then
/// sees the merge waiting for that batch, and the run ends with the worker counted as panicked.
struct SlotGuard<'a> {
    watch: &'a Watch,
    index: usize,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.watch.batch_handed_on(self.index);
    }
}

impl<F: EventFn> Worker<F> {
    /// Process whole batches until the dispatch channel closes or the merge is gone.
    fn run(self) {
        let _slot = SlotGuard {
            watch: &self.watch,
            index: self.index,
        };
        loop {
            // The lock is per batch, never per event; a waiting worker holds it while idle.
            let next = self
                .rx
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .blocking_recv();
            let Some(batch) = next else { return };
            self.watch.batch_taken(self.index, batch.seq);
            let processed = self.process(batch);
            self.watch.records_done(self.index);
            let sent = self.hand_on(processed);
            self.watch.batch_handed_on(self.index);
            if !sent {
                return;
            }
        }
    }

    /// Send a processed batch to the merge; `false` once the merge is gone.
    fn hand_on(&self, processed: Processed<F::Output>) -> bool {
        let processed = match self.tx.try_send(processed) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(p)) => p,
        };
        let start = std::time::Instant::now();
        let sent = self.tx.blocking_send(processed);
        self.metrics
            .record_blocked(Channel::Processed, start.elapsed());
        sent.is_ok()
    }

    /// Every record of the batch becomes exactly one outcome, whatever panics. Each record runs
    /// under its own `catch_unwind` ([`decide`]); the per-batch work around it (logging, for
    /// one) runs under a second guard that leaves the records with this function, so a panic
    /// there still yields the batch, every record dead-lettered as `internal_error`, and the
    /// merge never waits for a lost sequence number.
    fn process(&self, batch: Dispatched) -> Processed<F::Output> {
        let Dispatched {
            seq,
            records,
            token,
            permit,
            bytes,
            isolated,
            close_after,
        } = batch;
        let count = records.len() as u64;
        let decided = catch_unwind(AssertUnwindSafe(|| self.decide_all(&records)));
        let mut outputs = Vec::new();
        let mut dead_letters = Vec::new();
        let mut no_hits = 0u64;
        match decided {
            Ok(decisions) => {
                for (record, decision) in records.into_iter().zip(decisions) {
                    match decision {
                        Ok(Some(o)) => outputs.push(o),
                        Ok(None) => no_hits += 1,
                        Err(reason) => dead_letters.push(DeadLetter { record, reason }),
                    }
                }
            }
            // No logging here: the log path may be what panicked. The metrics still count it.
            Err(_payload) => {
                dead_letters = records
                    .into_iter()
                    .map(|record| DeadLetter {
                        record,
                        reason: DeadLetterReason::Panic {
                            stage: Stage::Worker,
                        },
                    })
                    .collect();
            }
        }
        let kinds: Vec<DeadLetterKind> = dead_letters.iter().map(DeadLetter::kind).collect();
        self.metrics
            .record_outcomes(outputs.len() as u64, no_hits, &kinds);
        Processed {
            seq,
            records: count,
            outputs,
            dead_letters,
            token,
            permit: Some(permit),
            bytes,
            isolated,
            close_after,
        }
    }

    /// The outcome of each record, in order.
    fn decide_all(
        &self,
        records: &[InputRecord],
    ) -> Vec<Result<Option<F::Output>, DeadLetterReason>> {
        let mut decisions = Vec::with_capacity(records.len());
        for record in records {
            self.watch.record_started(self.index);
            let decision = decide(self.event_fn.as_ref(), &self.policy, record);
            if let Err(reason) = &decision {
                debug!(kind = %reason.kind(), stage = %reason.stage(), reason = %reason, "record dead-lettered");
            }
            decisions.push(decision);
        }
        decisions
    }
}

/// Reassemble batches in dispatch order and pass them to the commit controller.
async fn merge<O>(
    mut rx: mpsc::Receiver<Processed<O>>,
    tx: mpsc::Sender<Processed<O>>,
    mut phase: watch::Receiver<Phase>,
    metrics: &Metrics,
    progress: &Watch,
) -> Result<(), PipelineFault> {
    let mut in_order = InOrder::new();
    loop {
        // Waiting here with batches held means the head is late: the watchdog times it.
        progress.merge_state(in_order.next_seq(), in_order.pending() > 0);
        let next = tokio::select! {
            biased;
            () = aborted(&mut phase) => return Ok(()),
            next = rx.recv() => next,
        };
        let Some(batch) = next else { break };
        in_order.push(batch.seq, batch)?;
        // Handing batches on (maybe blocked by a slow sink) is not waiting for the head.
        progress.merge_state(in_order.next_seq(), false);
        while let Some(mut batch) = in_order.pop() {
            // Release the in-flight window only once the batch is handed on in order.
            batch.permit = None;
            let start = Instant::now();
            let sent = tokio::select! {
                biased;
                () = aborted(&mut phase) => return Ok(()),
                sent = tx.send(batch) => sent,
            };
            metrics.record_blocked(Channel::Commit, start.elapsed());
            if sent.is_err() {
                return Ok(());
            }
        }
    }
    if in_order.pending() > 0 {
        return Err(PipelineFault::MergeGap {
            next: in_order.next_seq(),
        });
    }
    Ok(())
}

struct SourceTask<'a> {
    config: &'a PipelineConfig,
    policy: &'a ClassifyPolicy,
    metrics: &'a Metrics,
    health: &'a Health,
    window: Arc<Semaphore>,
    budget: ByteBudget,
    phase: watch::Receiver<Phase>,
    /// Ask the commit controller to close the open epoch through this batch sequence number.
    flush: &'a watch::Sender<Option<u64>>,
}

/// What the source task waits for next, besides commit requests and phase changes.
enum Need {
    Batch,
    RetryAt(Instant),
    /// Everything dispatched must be committed first (a suspect is next, or was last).
    Quiet,
    Permit,
    /// KiB permits of the byte budget.
    Bytes(u32),
    Slot,
}

/// What the source task has read and not yet dispatched, and where dispatch stands.
#[derive(Default)]
struct Outbox {
    /// The next batch sequence number.
    seq: u64,
    pending: VecDeque<Segment>,
    permit: Option<OwnedSemaphorePermit>,
    bytes: Option<OwnedSemaphorePermit>,
    /// Isolation (plan 0007 §5.3): the last batch the source committed, and whether the last
    /// one dispatched was a suspect.
    committed_through: Option<u64>,
    isolating: bool,
}

impl Outbox {
    /// What dispatching the next segment waits for; `None` when nothing is pending.
    fn need(&self, budget: &ByteBudget) -> Option<Need> {
        let next = self.pending.front()?;
        let quiet = self
            .committed_through
            .map_or(self.seq == 0, |c| c + 1 >= self.seq);
        Some(if (next.isolated || self.isolating) && !quiet {
            Need::Quiet
        } else if self.permit.is_none() {
            Need::Permit
        } else if self.bytes.is_none() {
            Need::Bytes(budget.permits_for(next.bytes))
        } else {
            Need::Slot
        })
    }

    /// Send the next segment into `slot`; the records and body bytes sent.
    fn dispatch(&mut self, slot: mpsc::Permit<'_, Dispatched>) -> Option<(u64, u64)> {
        let permit = self.permit.take()?;
        let bytes = self.bytes.take()?;
        let segment = self.pending.pop_front()?;
        let records = segment.records.len() as u64;
        self.isolating = segment.isolated;
        slot.send(Dispatched {
            seq: self.seq,
            records: segment.records,
            token: segment.token,
            permit,
            bytes: Bytes {
                bytes: segment.bytes,
                _permit: bytes,
            },
            isolated: segment.isolated,
            close_after: segment.close_after,
        });
        self.seq += 1;
        Some((records, segment.bytes))
    }
}

enum Step<'a> {
    Commit(Option<CommitRequest>),
    PhaseChanged,
    Batch(Result<Option<SourceBatch>, SourceError>),
    Retry,
    Permit(OwnedSemaphorePermit),
    Bytes(OwnedSemaphorePermit),
    Slot(mpsc::Permit<'a, Dispatched>),
    Closed,
}

impl SourceTask<'_> {
    async fn run<S: Source>(
        mut self,
        mut source: S,
        dispatch_tx: mpsc::Sender<Dispatched>,
        mut commit_rx: mpsc::Receiver<CommitRequest>,
    ) -> S {
        self.health.set_source(source.health());
        self.read(&mut source, dispatch_tx, &mut commit_rx).await;
        // Stop reading; keep serving commits for records already handed out.
        match timeout(self.commit_timeout(), source.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!(error = %e, "source shutdown failed"),
            Err(_) => warn!("source shutdown timed out"),
        }
        while let Some(request) = commit_rx.recv().await {
            self.serve(&mut source, request).await;
        }
        source
    }

    fn commit_timeout(&self) -> Duration {
        Duration::from_millis(self.config.commit.source_commit_timeout_ms)
    }

    /// Waiting for everything dispatched before `seq` to commit: ask the controller to close
    /// the open epoch through batch `seq − 1` now, not when its timer fires (security re-review
    /// M-b). Sends only when that raises the request, so a repeated wait is free.
    fn flush_through(&self, seq: u64) {
        let Some(through) = seq.checked_sub(1) else {
            return;
        };
        self.flush.send_if_modified(|asked| {
            let raise = *asked < Some(through);
            if raise {
                *asked = Some(through);
            }
            raise
        });
    }

    /// Queue a batch for dispatch, cut into segments that fit the byte budget.
    fn queue<S: Source>(&self, source: &S, batch: SourceBatch, out: &mut Outbox) {
        segments(
            source,
            self.policy,
            &self.config.inflight,
            batch,
            &mut out.pending,
        );
    }

    /// Commit for the controller; `true` if the source committed.
    async fn serve<S: Source>(&self, source: &mut S, request: CommitRequest) -> bool {
        let after = self.commit_timeout();
        let result = match timeout(after, source.commit(request.token)).await {
            Ok(result) => result,
            Err(_) => Err(SourceError::Timeout {
                operation: "source commit",
                after,
            }),
        };
        self.health.set_source(source.health());
        let committed = result.is_ok();
        // The controller may have given up (abort); then nobody needs the answer.
        let _ = request.reply.send(result);
        committed
    }

    /// Read and dispatch batches until the source ends, shutdown is requested, or the run aborts.
    async fn read<S: Source>(
        &mut self,
        source: &mut S,
        dispatch_tx: mpsc::Sender<Dispatched>,
        commit_rx: &mut mpsc::Receiver<CommitRequest>,
    ) {
        let limits = self.config.batch.limits();
        let window = Arc::clone(&self.window);
        let bytes = Arc::clone(&self.budget.semaphore);
        let mut backoff = Backoff::new(self.config.retry);
        let mut out = Outbox::default();
        let mut retry_at: Option<Instant> = None;
        let mut blocked_since: Option<Instant> = None;
        loop {
            let phase = *self.phase.borrow_and_update();
            // Draining still dispatches what was already read; aborting drops it (redelivered).
            if phase == Phase::Abort || (phase == Phase::Draining && out.pending.is_empty()) {
                return;
            }
            let need = out
                .need(&self.budget)
                .unwrap_or_else(|| retry_at.map_or(Need::Batch, Need::RetryAt));
            if matches!(need, Need::Quiet) {
                self.flush_through(out.seq);
            }
            if matches!(need, Need::Permit | Need::Bytes(_) | Need::Slot) && blocked_since.is_none()
            {
                blocked_since = Some(Instant::now());
                self.health.set_blocked(blocked_since);
            }
            let step = tokio::select! {
                biased;
                request = commit_rx.recv() => Step::Commit(request),
                changed = self.phase.changed() => match changed {
                    Ok(()) => Step::PhaseChanged,
                    Err(_) => Step::Closed,
                },
                step = async {
                    match need {
                        Need::Batch => Step::Batch(source.next_batch(limits).await),
                        Need::RetryAt(at) => {
                            sleep_until(at).await;
                            Step::Retry
                        }
                        // Woken by a commit request (the branch above) or a phase change.
                        Need::Quiet => std::future::pending().await,
                        Need::Permit => match Arc::clone(&window).acquire_owned().await {
                            Ok(p) => Step::Permit(p),
                            Err(_) => Step::Closed,
                        },
                        Need::Bytes(n) => match Arc::clone(&bytes).acquire_many_owned(n).await {
                            Ok(p) => Step::Bytes(p),
                            Err(_) => Step::Closed,
                        },
                        Need::Slot => match dispatch_tx.reserve().await {
                            Ok(slot) => Step::Slot(slot),
                            Err(_) => Step::Closed,
                        },
                    }
                } => step,
            };
            match step {
                Step::Commit(Some(request)) => {
                    let through = request.through;
                    if self.serve(source, request).await {
                        out.committed_through = Some(through);
                    }
                }
                Step::Commit(None) | Step::Closed => return,
                Step::PhaseChanged => {}
                Step::Retry => retry_at = None,
                Step::Batch(Ok(Some(batch))) => {
                    backoff.reset();
                    self.health.set_source(source.health());
                    self.queue(source, batch, &mut out);
                }
                Step::Batch(Ok(None)) => {
                    self.health.set_source(source.health());
                    return;
                }
                Step::Batch(Err(e)) => {
                    self.metrics.record_source_error();
                    self.health.set_source(source.health());
                    let delay = backoff.next_delay();
                    warn!(error = %e, retry_in_ms = delay.as_millis(), "source read failed");
                    retry_at = Some(Instant::now() + delay);
                }
                Step::Permit(p) => out.permit = Some(p),
                Step::Bytes(p) => out.bytes = Some(p),
                Step::Slot(slot) => {
                    if let Some((records, bytes)) = out.dispatch(slot) {
                        self.metrics.record_dispatch(records);
                        self.metrics.record_bytes_dispatched(bytes);
                    }
                    if let Some(since) = blocked_since.take() {
                        self.metrics
                            .record_blocked(Channel::Dispatch, since.elapsed());
                        self.health.set_blocked(None);
                    }
                }
            }
        }
    }
}

/// An epoch being assembled: the batches since the last commit.
struct Epoch<O> {
    records: u64,
    outputs: Vec<O>,
    dead_letters: Vec<DeadLetter>,
    /// The first batch's sequence number.
    first: Option<u64>,
    /// The last batch's token and sequence number.
    last: Option<(CommitToken, u64)>,
    closes_at: Option<Instant>,
    /// The epoch's share of the byte budget, given back when the epoch is dropped: after its
    /// commit, or with the run.
    bytes: Vec<Bytes>,
}

impl<O> Epoch<O> {
    fn new() -> Self {
        Self {
            records: 0,
            outputs: Vec::new(),
            dead_letters: Vec::new(),
            first: None,
            last: None,
            closes_at: None,
            bytes: Vec::new(),
        }
    }

    fn add(&mut self, batch: Processed<O>, interval: Duration) {
        if self.closes_at.is_none() {
            self.closes_at = Some(Instant::now() + interval);
        }
        self.first.get_or_insert(batch.seq);
        self.records += batch.records;
        self.outputs.extend(batch.outputs);
        self.dead_letters.extend(batch.dead_letters);
        self.last = Some((batch.token, batch.seq));
        self.bytes.push(batch.bytes);
    }

    /// Where a request to close through batch `through` stands against this epoch.
    fn flush(&self, through: u64) -> Flush {
        match (self.first, &self.last) {
            (Some(first), _) if first > through => Flush::Stale,
            (Some(_), Some((_, last))) if *last >= through => Flush::Now,
            _ => Flush::Later,
        }
    }
}

/// A flush request against the open epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flush {
    /// The epoch holds the batch: close it.
    Now,
    /// The batch has not reached the epoch yet.
    Later,
    /// An earlier epoch held the batch and has closed.
    Stale,
}

/// What woke the commit controller.
enum Wake<O> {
    Timer,
    Flush,
    Input(Option<Processed<O>>),
}

struct CommitController<'a> {
    config: &'a PipelineConfig,
    metrics: &'a Metrics,
    health: &'a Health,
    phase: watch::Receiver<Phase>,
    /// The source task's requests to close the open epoch through a batch.
    flush: watch::Receiver<Option<u64>>,
}

/// The run was aborted mid-commit.
struct Aborted;

#[derive(Clone, Copy)]
enum Publish {
    DeadLetters,
    Messages,
}

impl CommitController<'_> {
    async fn run<K: Sink>(
        mut self,
        mut sink: K,
        mut rx: mpsc::Receiver<Processed<K::Message>>,
        commit_tx: mpsc::Sender<CommitRequest>,
    ) -> (K, Result<(), PipelineFault>) {
        self.health.set_sink(sink.health());
        let interval = Duration::from_millis(self.config.commit.interval_ms);
        let mut epoch = Epoch::new();
        // A flush request not yet met: close the epoch once it holds this batch.
        let mut flush: Option<u64> = None;
        loop {
            let closes_at = epoch.closes_at;
            let wake = tokio::select! {
                biased;
                () = aborted(&mut self.phase) => return (sink, Ok(())),
                // The sender lives as long as the run, so this never fails before it ends.
                Ok(()) = self.flush.changed() => Wake::Flush,
                () = async {
                    match closes_at {
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => Wake::Timer,
                next = rx.recv() => Wake::Input(next),
            };
            let close = match wake {
                Wake::Timer => true,
                Wake::Flush => {
                    flush = *self.flush.borrow_and_update();
                    false
                }
                Wake::Input(None) => {
                    // Input finished: commit the last epoch, then stop.
                    let result = self.commit(&mut sink, epoch, &commit_tx).await;
                    return (sink, result.unwrap_or(Ok(())));
                }
                Wake::Input(Some(batch)) => {
                    // A suspect gets an epoch of its own. The source task already waited for
                    // everything before it to commit; this only guards that.
                    if batch.isolated
                        && epoch.last.is_some()
                        && let Some(end) = self.close(&mut sink, &mut epoch, &commit_tx).await
                    {
                        return (sink, end);
                    }
                    let close_after = batch.close_after;
                    epoch.add(batch, interval);
                    close_after || epoch.records >= self.config.commit.max_records
                }
            };
            let flush_now = match flush.map(|through| epoch.flush(through)) {
                Some(Flush::Now) => {
                    flush = None;
                    true
                }
                Some(Flush::Stale) => {
                    flush = None;
                    false
                }
                Some(Flush::Later) | None => false,
            };
            let close = close || flush_now;
            if close && let Some(end) = self.close(&mut sink, &mut epoch, &commit_tx).await {
                return (sink, end);
            }
        }
    }

    /// Commit the open epoch and start a new one. `Some(end)`: the run must stop with `end`.
    async fn close<K: Sink>(
        &mut self,
        sink: &mut K,
        epoch: &mut Epoch<K::Message>,
        commit_tx: &mpsc::Sender<CommitRequest>,
    ) -> Option<Result<(), PipelineFault>> {
        let done = std::mem::replace(epoch, Epoch::new());
        match self.commit(sink, done, commit_tx).await {
            Ok(Ok(())) => None,
            Ok(Err(fault)) => Some(Err(fault)),
            Err(Aborted) => Some(Ok(())),
        }
    }

    /// Commit one epoch: dead letters, then messages, then the source. `Err(Aborted)` when the
    /// deadline passed first; nothing was committed then.
    async fn commit<K: Sink>(
        &mut self,
        sink: &mut K,
        mut epoch: Epoch<K::Message>,
        commit_tx: &mpsc::Sender<CommitRequest>,
    ) -> Result<Result<(), PipelineFault>, Aborted> {
        let Some((token, through)) = epoch.last.take() else {
            return Ok(Ok(()));
        };
        let started = Instant::now();
        if !epoch.dead_letters.is_empty()
            && let Err(fault) = self
                .publish(sink, Publish::DeadLetters, &mut epoch.dead_letters, &[])
                .await?
        {
            return Ok(Err(fault));
        }
        if !epoch.outputs.is_empty()
            && let Err(fault) = self
                .publish(sink, Publish::Messages, &mut [], &epoch.outputs)
                .await?
        {
            return Ok(Err(fault));
        }
        if let Err(fault) = self.commit_source(token, through, commit_tx).await? {
            return Ok(Err(fault));
        }
        self.metrics.record_commit(epoch.records);
        self.metrics
            .record_bytes_committed(epoch.bytes.iter().map(|b| b.bytes).sum());
        debug!(
            records = epoch.records,
            dead_letters = epoch.dead_letters.len(),
            messages = epoch.outputs.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "epoch committed"
        );
        Ok(Ok(()))
    }

    /// Publish until every item is confirmed. Transient failures retry forever, with backoff,
    /// unless aborted. A dead letter the sink can never publish falls back, once, to the
    /// `unpublishable` kind with minimal headers; any other permanent failure is a fault.
    async fn publish<K: Sink>(
        &mut self,
        sink: &mut K,
        what: Publish,
        letters: &mut [DeadLetter],
        messages: &[K::Message],
    ) -> Result<Result<(), PipelineFault>, Aborted> {
        let after = Duration::from_millis(self.config.commit.publish_timeout_ms);
        let mut backoff = Backoff::new(self.config.retry);
        loop {
            let call = async {
                let result = match what {
                    Publish::DeadLetters => {
                        timeout(after, sink.publish_dead_letters(&*letters)).await
                    }
                    Publish::Messages => timeout(after, sink.publish(messages)).await,
                };
                result.unwrap_or(Err(SinkError::Timeout {
                    operation: "publish",
                    after,
                }))
            };
            let result = tokio::select! {
                biased;
                () = aborted(&mut self.phase) => return Err(Aborted),
                result = call => result,
            };
            self.health.set_sink(sink.health());
            match result {
                Ok(()) => {
                    self.health.publish_succeeded();
                    return Ok(Ok(()));
                }
                Err(SinkError::Unpublishable { index }) => {
                    let fell_back = match what {
                        Publish::DeadLetters => letters.get_mut(index).and_then(|letter| {
                            let (kind, stage) = (letter.kind(), letter.stage());
                            letter.fall_back_to_unpublishable().then_some((kind, stage))
                        }),
                        Publish::Messages => None,
                    };
                    let Some((kind, stage)) = fell_back else {
                        warn!(
                            index,
                            "the sink can never publish an item, and it has no fallback"
                        );
                        return Ok(Err(PipelineFault::Unpublishable));
                    };
                    self.metrics.record_unpublishable();
                    warn!(
                        index,
                        kind = %kind,
                        stage = %stage,
                        "dead letter cannot be published: republishing it as unpublishable"
                    );
                }
                Err(e) => {
                    self.metrics.record_publish_retry();
                    self.health.publish_failed(Instant::now());
                    let delay = backoff.next_delay();
                    warn!(error = %e, retry_in_ms = delay.as_millis(), "publish failed; nothing is committed until it succeeds");
                    tokio::select! {
                        biased;
                        () = aborted(&mut self.phase) => return Err(Aborted),
                        () = sleep(delay) => {}
                    }
                }
            }
        }
    }

    /// Ask the source task to commit `token`, retrying until it succeeds.
    async fn commit_source(
        &mut self,
        token: CommitToken,
        through: u64,
        commit_tx: &mpsc::Sender<CommitRequest>,
    ) -> Result<Result<(), PipelineFault>, Aborted> {
        let mut backoff = Backoff::new(self.config.retry);
        loop {
            let (reply, answer) = oneshot::channel();
            let request = CommitRequest {
                token: token.clone(),
                through,
                reply,
            };
            let result = tokio::select! {
                biased;
                () = aborted(&mut self.phase) => return Err(Aborted),
                result = async {
                    commit_tx.send(request).await.map_err(|_| PipelineFault::SourceGone)?;
                    answer.await.map_err(|_| PipelineFault::SourceGone)
                } => result,
            };
            match result {
                Err(fault) => return Ok(Err(fault)),
                Ok(Ok(())) => return Ok(Ok(())),
                Ok(Err(e)) => {
                    self.metrics.record_commit_retry();
                    let delay = backoff.next_delay();
                    warn!(error = %e, retry_in_ms = delay.as_millis(), "source commit failed");
                    tokio::select! {
                        biased;
                        () = aborted(&mut self.phase) => return Err(Aborted),
                        () = sleep(delay) => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemorySource;
    use crate::record::RecordMeta;

    fn processed(seq: u64, budget: &Arc<Semaphore>) -> Processed<u64> {
        Processed {
            seq,
            records: 1,
            outputs: vec![seq],
            dead_letters: Vec::new(),
            token: CommitToken::Memory(seq + 1),
            permit: None,
            bytes: Bytes {
                bytes: 1,
                _permit: Arc::clone(budget).try_acquire_owned().unwrap(),
            },
            isolated: false,
            close_after: false,
        }
    }

    /// Security re-review M-a (1): a batch is cut wherever the next record would take a
    /// segment over the budget, as well as around suspects; each cut commits a prefix.
    #[test]
    fn segments_are_cut_at_the_byte_budget_and_around_suspects() {
        let suspect = RecordMeta {
            delivery_count: Some(4),
            redelivered: true,
            ..RecordMeta::default()
        };
        let policy = ClassifyPolicy {
            delivery_limit: Some(5),
            ..ClassifyPolicy::source_built(100)
        };
        // Body lengths; `S` marks the suspect.
        let lens = [40, 40, 40, 10, 100, 30, 30, 30];
        let records = lens
            .iter()
            .enumerate()
            .map(|(i, len)| {
                let record = InputRecord::new(vec![0; *len]);
                if i == 4 {
                    record.with_meta(suspect.clone())
                } else {
                    record
                }
            })
            .collect();
        // Records 10..18 of the source, so the batch's own token is Memory(18).
        let batch = SourceBatch {
            records,
            commit: CommitToken::Memory(18),
        };
        let source = MemorySource::from_records(Vec::new());
        let mut out = VecDeque::new();
        let inflight = InflightConfig {
            max_bytes: 100,
            output_factor: 0,
        };
        segments(&source, &policy, &inflight, batch, &mut out);
        let got: Vec<(usize, u64, CommitToken, bool, bool)> = out
            .iter()
            .map(|s| {
                (
                    s.records.len(),
                    s.bytes,
                    s.token.clone(),
                    s.isolated,
                    s.close_after,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (2, 80, CommitToken::Memory(12), false, false),
                (2, 50, CommitToken::Memory(14), false, true),
                (1, 100, CommitToken::Memory(15), true, true),
                (3, 90, CommitToken::Memory(18), false, false),
            ]
        );
    }

    /// Security re-review M-b: a flush closes the epoch once it holds the batch, waits while
    /// the batch is still in a worker, and is dropped once an earlier epoch closed with it.
    #[test]
    fn a_flush_closes_the_epoch_that_holds_its_batch() {
        let budget = Arc::new(Semaphore::new(8));
        let interval = Duration::from_secs(1);
        let mut epoch = Epoch::new();
        assert_eq!(epoch.flush(3), Flush::Later, "empty: not arrived yet");
        epoch.add(processed(2, &budget), interval);
        assert_eq!(epoch.flush(3), Flush::Later);
        assert_eq!(epoch.flush(1), Flush::Stale);
        epoch.add(processed(3, &budget), interval);
        assert_eq!(epoch.flush(3), Flush::Now);
        assert_eq!(epoch.flush(2), Flush::Now);
        assert_eq!(epoch.flush(4), Flush::Later);
    }
}
