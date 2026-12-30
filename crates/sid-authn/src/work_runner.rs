// SPDX-License-Identifier: AGPL-3.0-only
//! Storage-backed worker for durable work. It finds pending work in storage
//! on start and while running (a wake-up only shortens the wait, losing one
//! strands nothing), runs each item under a lease with bounded concurrency,
//! and records every outcome fenced by the claim generation.

use async_trait::async_trait;
use sid_core::models::{ClaimedWork, NewWork, WorkCompletion, WorkFailure, WorkKind};
use sid_plugin::WorkStore;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;

mod observation;
use observation::{KindObservation, Settled};

/// Result of one attempt at a piece of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkOutcome {
    /// Done: recorded completed, with what it produced (a provider receipt).
    Done(Option<String>),
    /// Done, owing `follow_up` (the next stage of the work), stored in the
    /// commit that records it completed.
    DoneWith {
        result: Option<String>,
        follow_up: Vec<NewWork>,
    },
    /// Not done this time; tried again on the handler's schedule until
    /// attempts run out.
    Retry(String),
    /// Unknown whether the effect happened (the reply was lost); recorded as
    /// such and tried again under the kind's idempotency rules.
    Ambiguous(String),
    /// Can never succeed (a rejected recipient): failed now, no retry.
    Permanent(String),
    /// Some of the work's independent parts are done and others are not. The
    /// next attempt, a replay included, is given `progress` as its payload.
    Partial {
        progress: Vec<u8>,
        error: String,
        /// Whether an unfinished part may have had its effect.
        ambiguous: bool,
        /// Whether an unfinished part can still succeed; otherwise the work
        /// fails now.
        retry: bool,
    },
    /// No longer owed (its target was removed since): recorded cancelled
    /// with the reason, neither done nor a dead letter.
    Cancelled(String),
}

/// Delays between attempts: the delay after attempt `n` is entry `n - 1`,
/// the last entry repeating once the schedule is exhausted.
#[derive(Debug, Clone, Copy)]
pub struct RetrySchedule(&'static [Duration]);

impl RetrySchedule {
    /// A schedule of at least one delay, each at most one day (so a retry
    /// time is always representable).
    pub const fn new(delays: &'static [Duration]) -> Self {
        assert!(!delays.is_empty(), "a retry schedule needs a delay");
        let mut i = 0;
        while i < delays.len() {
            assert!(
                delays[i].as_secs() <= 86_400,
                "a retry delay is at most one day"
            );
            i += 1;
        }
        Self(delays)
    }

    /// Delay after attempt `attempt` (counted from 1).
    pub fn after(&self, attempt: u32) -> Duration {
        debug_assert!(attempt >= 1, "a claimed attempt counts from 1");
        let index = usize::try_from(attempt.max(1) - 1).unwrap_or(usize::MAX);
        self.0[index.min(self.0.len() - 1)]
    }
}

/// Performs one kind of work. A handler may run more than once for the same
/// work (a lease can run out mid-attempt), so its effect must tolerate that.
#[async_trait]
pub trait WorkHandler: Send + Sync + 'static {
    fn kind(&self) -> &WorkKind;

    /// When a failed attempt is tried again; the policy belongs to the kind
    /// (a delivery channel, a relay) rather than to the runner.
    fn retry_schedule(&self) -> RetrySchedule;

    /// Work committed together with the failure that ends `work` (its
    /// dead-letter alert), or `None` when the kind raises none.
    fn on_dead(&self, work: &ClaimedWork, error: &str) -> Option<NewWork>;

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome;
}

/// Bounds and timing of a runner.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// Attempts running at once.
    pub concurrency: usize,
    /// How long a claim is held; an attempt should finish well within it.
    pub lease: Duration,
    /// How often storage is scanned when nothing wakes the runner.
    pub scan_interval: Duration,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            concurrency: 8,
            // Longer than one call to a loaded service (60 s) with the steps
            // around it: a slow attempt is not run a second time beside itself.
            lease: Duration::from_secs(90),
            scan_interval: Duration::from_secs(5),
        }
    }
}

/// Shortens the runner's wait after work was committed.
#[derive(Clone)]
pub struct WorkWaker(Arc<Notify>);

impl WorkWaker {
    pub fn wake(&self) {
        self.0.notify_one();
    }
}

/// A kind's handler and its observation.
struct Kind {
    handler: Arc<dyn WorkHandler>,
    observation: KindObservation,
}

pub struct WorkRunner {
    storage: Arc<dyn WorkStore>,
    handlers: HashMap<WorkKind, Kind>,
    kinds: Vec<WorkKind>,
    worker: String,
    config: RunnerConfig,
    wake: Arc<Notify>,
    slots: Arc<Semaphore>,
}

impl WorkRunner {
    /// A runner named `worker` (distinct per process) over `handlers`, one per kind.
    pub fn new(
        storage: Arc<dyn WorkStore>,
        worker: impl Into<String>,
        handlers: Vec<Arc<dyn WorkHandler>>,
        config: RunnerConfig,
    ) -> sid_core::Result<Self> {
        let invalid = |what: &str| Err(sid_core::Error::Validation(format!("work runner: {what}")));
        if config.concurrency == 0 {
            return invalid("concurrency must be positive");
        }
        if config.lease.is_zero() || config.scan_interval.is_zero() {
            return invalid("lease and scan interval must be positive");
        }
        let mut by_kind = HashMap::with_capacity(handlers.len());
        for handler in handlers {
            let kind = handler.kind().clone();
            let observation = KindObservation::new(&kind);
            if by_kind
                .insert(
                    kind.clone(),
                    Kind {
                        handler,
                        observation,
                    },
                )
                .is_some()
            {
                return invalid(&format!("two handlers for work kind {}", kind.as_str()));
            }
        }
        Ok(Self {
            storage,
            kinds: by_kind.keys().cloned().collect(),
            handlers: by_kind,
            worker: worker.into(),
            slots: Arc::new(Semaphore::new(config.concurrency)),
            config,
            wake: Arc::new(Notify::new()),
        })
    }

    pub fn waker(&self) -> WorkWaker {
        WorkWaker(Arc::clone(&self.wake))
    }

    /// Run until `shutdown` resolves, then wait for attempts in flight.
    pub async fn run(self, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        let (completer, completions) = mpsc::channel(self.config.concurrency);
        let committer = tokio::spawn(commit_completions(
            Arc::clone(&self.storage),
            completions,
            self.config.concurrency,
        ));
        let mut in_flight = JoinSet::new();
        loop {
            while in_flight.try_join_next().is_some() {}
            if self.claim_into(&mut in_flight, &completer).await == Some(true) {
                // Every free slot was filled: more work may be due right away.
                continue;
            }
            tokio::select! {
                () = &mut shutdown => break,
                () = self.wake.notified() => {}
                () = tokio::time::sleep(self.config.scan_interval) => {}
            }
        }
        while in_flight.join_next().await.is_some() {}
        // The last sender goes with the runner: the committer drains and ends.
        drop(completer);
        if let Err(e) = committer.await {
            tracing::error!(error = %e, "the work completion committer ended abnormally");
        }
    }

    /// Claim due work for the free slots and start it. Returns whether every
    /// free slot was filled, or `None` when nothing could be claimed.
    async fn claim_into(&self, in_flight: &mut JoinSet<()>, completer: &Completer) -> Option<bool> {
        let free = self.slots.available_permits();
        if free == 0 || self.kinds.is_empty() {
            return None;
        }
        let limit = u32::try_from(free).unwrap_or(u32::MAX);
        let claimed = match self
            .storage
            .claim_work(&self.kinds, &self.worker, limit, self.config.lease)
            .await
        {
            Ok(claimed) => claimed,
            Err(e) => {
                tracing::warn!(error = %e, "claiming durable work failed");
                return None;
            }
        };
        let full = claimed.len() == free;
        for work in claimed {
            let Some(Kind {
                handler,
                observation,
            }) = self.handlers.get(&work.kind)
            else {
                // Storage returned a kind that was not asked for; its lease runs
                // out and a runner that handles it takes it.
                tracing::error!(work = %work.id, kind = work.kind.as_str(), "claimed work of an unhandled kind");
                continue;
            };
            let slot = Arc::clone(&self.slots)
                .try_acquire_owned()
                .expect("only this loop takes slots and it claimed no more than were free");
            let storage = Arc::clone(&self.storage);
            let completer = completer.clone();
            let wake = Arc::clone(&self.wake);
            let handler = Arc::clone(handler);
            // Moved into the attempt: a panic or an abort drops it unsettled.
            let observed = observation.start(&work);
            in_flight.spawn(async move {
                let settled = attempt(storage.as_ref(), &completer, handler.as_ref(), &work).await;
                observed.settle(settled);
                drop(slot);
                wake.notify_one();
            });
        }
        Some(full)
    }
}

/// A done attempt handed to the committer, with where its outcome goes.
type Pending = (WorkCompletion, oneshot::Sender<sid_core::Result<bool>>);
type Completer = mpsc::Sender<Pending>;

/// Commit done attempts as they arrive: whatever is ready when a commit can
/// start goes in it, up to `max`, so nothing waits for a batch to fill. Each
/// item stays fenced by its own claim and its owed work commits with it. An
/// error leaves each item's outcome unknown, as a lost single completion
/// does: an item already recorded stays completed, any other stays claimed
/// until its lease runs out and is attempted again.
async fn commit_completions(
    storage: Arc<dyn WorkStore>,
    mut completions: mpsc::Receiver<Pending>,
    max: usize,
) {
    let mut batch = Vec::with_capacity(max);
    while completions.recv_many(&mut batch, max).await > 0 {
        let (works, replies): (Vec<_>, Vec<_>) = batch.drain(..).unzip();
        let recorded = storage.complete_works(&works).await;
        for (i, reply) in replies.into_iter().enumerate() {
            let outcome = match &recorded {
                Ok(done) => Ok(*done
                    .get(i)
                    .expect("a store answers every completion it was given")),
                Err(e) => Err(sid_core::Error::Storage(e.to_string())),
            };
            // An attempt that is gone (aborted at shutdown) has nobody to tell.
            if reply.send(outcome).is_err() {
                tracing::debug!("a completed attempt ended before its outcome was recorded");
            }
        }
    }
}

/// Why work whose last attempt was abandoned ended.
pub use sid_core::models::ABANDONED_LAST_ATTEMPT;

/// Run one attempt and record its outcome.
async fn attempt(
    storage: &dyn WorkStore,
    completer: &Completer,
    handler: &dyn WorkHandler,
    work: &ClaimedWork,
) -> Settled {
    if work.attempt > work.max_attempts {
        return abandoned(storage, handler, work).await;
    }
    let (error, ambiguous, retry, progress) = match handler.handle(work).await {
        WorkOutcome::Done(result) => {
            let recorded = complete(completer, work, result, Vec::new()).await;
            return report(work, recorded, Settled::Completed);
        }
        WorkOutcome::DoneWith { result, follow_up } => {
            let recorded = complete(completer, work, result, follow_up).await;
            return report(work, recorded, Settled::Completed);
        }
        WorkOutcome::Cancelled(reason) => {
            let failure = WorkFailure {
                on_dead: None,
                error: reason,
                ambiguous: false,
                retry_at: None,
                cancelled: true,
                progress: None,
            };
            return report(
                work,
                storage.fail_work(work.id, work.generation, &failure).await,
                Settled::Cancelled,
            );
        }
        WorkOutcome::Retry(error) => (error, false, true, None),
        WorkOutcome::Ambiguous(error) => (error, true, true, None),
        WorkOutcome::Permanent(error) => (error, false, false, None),
        WorkOutcome::Partial {
            progress,
            error,
            ambiguous,
            retry,
        } => (error, ambiguous, retry, Some(progress)),
    };
    let retry_at = retry.then(|| {
        let delay = handler.retry_schedule().after(work.attempt);
        jiff::Timestamp::now()
            + jiff::SignedDuration::try_from(delay).expect("a retry delay is at most one day")
    });
    // The alert is offered on every failure; storage commits it only when
    // this failure ends the work.
    // The store ends the work when no attempt is left, as this does.
    let settled = if !retry || work.attempt >= work.max_attempts {
        Settled::Failed
    } else if ambiguous {
        Settled::Ambiguous
    } else {
        Settled::Retried
    };
    let failure = WorkFailure {
        on_dead: handler.on_dead(work, &error),
        error,
        ambiguous,
        retry_at,
        cancelled: false,
        progress,
    };
    report(
        work,
        storage.fail_work(work.id, work.generation, &failure).await,
        settled,
    )
}

/// End `work`, handed out past its last attempt because that attempt was
/// abandoned (its worker gone with the lease): it is not run again, and its
/// failure commits with the kind's dead-letter alert, as every failure that
/// ends work does. The abandoned attempt may have had its effect, so the
/// failure is recorded ambiguous; the alert names the last real attempt.
async fn abandoned(
    storage: &dyn WorkStore,
    handler: &dyn WorkHandler,
    work: &ClaimedWork,
) -> Settled {
    let last = ClaimedWork {
        attempt: work.max_attempts,
        ..work.clone()
    };
    let failure = WorkFailure {
        on_dead: handler.on_dead(&last, ABANDONED_LAST_ATTEMPT),
        error: ABANDONED_LAST_ATTEMPT.into(),
        ambiguous: true,
        retry_at: None,
        cancelled: false,
        progress: None,
    };
    report(
        work,
        storage.fail_work(work.id, work.generation, &failure).await,
        Settled::Failed,
    )
}

/// Record `work` done through the committer.
async fn complete(
    completer: &Completer,
    work: &ClaimedWork,
    result: Option<String>,
    owed: Vec<NewWork>,
) -> sid_core::Result<bool> {
    let (reply, outcome) = oneshot::channel();
    let completion = WorkCompletion {
        id: work.id,
        generation: work.generation,
        result,
        owed,
    };
    let gone = || sid_core::Error::Internal("the work completion committer is gone".into());
    completer
        .send((completion, reply))
        .await
        .map_err(|_| gone())?;
    outcome.await.map_err(|_| gone())?
}

/// `settled` when the outcome was recorded; otherwise why it was not.
fn report(work: &ClaimedWork, recorded: sid_core::Result<bool>, settled: Settled) -> Settled {
    match recorded {
        Ok(true) => settled,
        Ok(false) => {
            tracing::warn!(
                work = %work.id,
                "durable work was reclaimed before its outcome was recorded"
            );
            Settled::Reclaimed
        }
        // The claim stays until its lease runs out; the work is then retried.
        Err(e) => {
            tracing::warn!(work = %work.id, error = %e, "recording a work outcome failed");
            Settled::Unrecorded
        }
    }
}

#[cfg(test)]
mod tests;
