// SPDX-License-Identifier: AGPL-3.0-only
//! Durable work capability: required work stored, claimed by one worker at a
//! time under a fenced lease, retried, and ended in a recorded outcome.
//!
//! A state owner that owes work adds it inside its own transaction through its
//! backend; the methods here cover work accepted on its own (an inbound event,
//! a fan-out) and the worker side. Attempts, errors and outcomes are recorded
//! on the work itself.

use async_trait::async_trait;
use sid_core::Result;
use sid_core::models::{
    ClaimedWork, EndedWork, FailedWorkCursor, NewWork, WorkCompletion, WorkFailure, WorkId,
    WorkKind, WorkRecord, WorkReplay, WorkSnapshot, WorkState,
};

#[async_trait]
pub trait WorkStore: Send + Sync {
    /// Store `work`. Returns `false`, writing nothing, when work with its id
    /// already exists (the same obligation again). The backlog is not
    /// counted or bounded here: requests are limited where they enter, and a
    /// failure to store the work fails the call, never drops it.
    async fn enqueue_work(&self, work: &NewWork) -> Result<bool>;

    /// Claim up to `limit` due work of `kinds` for `worker`, leased for
    /// `lease`. Work whose lease ran out is claimable again, with a new
    /// generation; work past its expiry is recorded expired and not returned.
    /// Work whose last attempt was abandoned (or that arrived on it by
    /// import) is claimed once more with an attempt beyond its maximum, and
    /// is never run again: the claim lets the worker end it with its kind's
    /// dead-letter alert through [`Self::fail_work`], which the store cannot
    /// compose. A store never ends such work by itself.
    async fn claim_work(
        &self,
        kinds: &[WorkKind],
        worker: &str,
        limit: u32,
        lease: std::time::Duration,
    ) -> Result<Vec<ClaimedWork>>;

    /// Record that claimed work was done, with what it produced. Returns
    /// `false`, writing nothing, when `generation` is no longer the current claim.
    async fn complete_work(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
    ) -> Result<bool>;

    /// Record claimed work done, as [`Self::complete_work`] does, with the
    /// follow-up work `owed` in the same commit: both are stored or neither.
    /// Returns `false`, writing nothing, when `generation` is no longer the
    /// current claim. A child already stored is accepted again, as by
    /// [`Self::enqueue_work`].
    async fn complete_work_owing(
        &self,
        id: WorkId,
        generation: i64,
        result: Option<&str>,
        owed: &[NewWork],
    ) -> Result<bool>;

    /// Record several done attempts, each as [`Self::complete_work_owing`]
    /// does, fenced by its own claim: an item whose generation is no longer
    /// the current claim is refused alone (`false` at its position) and
    /// stores none of its owed work, even beside the current claim of the
    /// same work. A backend commits them in one transaction, so a batch is
    /// never recorded in part; an error still leaves the outcome unknown (a
    /// commit whose reply was lost recorded them all). The default, for
    /// stores without a transaction over several items, records them one by
    /// one: on an error the items before it may already be recorded.
    async fn complete_works(&self, works: &[WorkCompletion]) -> Result<Vec<bool>> {
        let mut done = Vec::with_capacity(works.len());
        for work in works {
            done.push(
                self.complete_work_owing(
                    work.id,
                    work.generation,
                    work.result.as_deref(),
                    &work.owed,
                )
                .await?,
            );
        }
        Ok(done)
    }

    /// Record a failed attempt: the work is due again at `failure.retry_at`,
    /// or failed (dead-letter) when that is `None` or no attempts remain, in
    /// which case `failure.on_dead` is enqueued in the same transaction.
    /// `failure.progress`, when given, becomes the payload in the same write,
    /// whatever state the work ends in. Returns `false`, writing nothing,
    /// when `generation` is no longer the current claim.
    async fn fail_work(&self, id: WorkId, generation: i64, failure: &WorkFailure) -> Result<bool>;

    /// Replace the payload of claimed work before its effect starts: a plan
    /// the attempt fixed, which every later attempt must follow. The claim,
    /// its lease and the work's identity stay. Returns `false`, writing
    /// nothing, when `generation` is no longer the current claim.
    async fn record_work_plan(&self, id: WorkId, generation: i64, payload: &[u8]) -> Result<bool>;

    /// The stored record of a piece of work.
    async fn get_work(&self, id: WorkId) -> Result<Option<WorkRecord>>;

    /// Failed (dead-letter) work of `kind` from the most recently failed, at
    /// most `limit` items after `after` (the whole listing from its start
    /// when `None`). Work that failed while a listing is read may be missed
    /// by that listing; none is given twice.
    async fn list_failed_work(
        &self,
        kind: &WorkKind,
        after: Option<FailedWorkCursor>,
        limit: u32,
    ) -> Result<Vec<WorkSnapshot>>;

    /// Owe failed work of `kind` one more attempt: the same work, under its
    /// own id and payload, is due at once and fails again when that attempt
    /// does. Its recorded attempts and last error stay. Only failed work
    /// within its validity changes; the caller is the one authorized to ask.
    async fn replay_failed_work(&self, id: WorkId, kind: &WorkKind) -> Result<WorkReplay>;

    /// Drop work of `kind` that ended, in an outcome `ended` covers, before
    /// `before`; open work is never touched. Its kind's owner decides when an
    /// ended item is no longer needed. Returns how many were dropped.
    async fn purge_ended_work(
        &self,
        kind: &WorkKind,
        ended: EndedWork,
        before: jiff::Timestamp,
    ) -> Result<u64>;

    /// Whether any work of `kind` is stored, in any state, until it is purged.
    /// The default reads every item; a backend that can ask for one answers
    /// with a query instead.
    async fn has_work_of_kind(&self, kind: &WorkKind) -> Result<bool> {
        Ok(self
            .export_work()
            .await?
            .iter()
            .any(|work| &work.record.kind == kind))
    }

    /// Whether any work of any kind is claimable now: pending work that is
    /// due, or claimed work whose lease may have run out. Claims and changes
    /// nothing: a host that brings up a store's worker only when it owes
    /// something asks this first. The default reads every item and counts
    /// all claimed work, whose lease it cannot see, as possibly lapsed; a
    /// backend that can ask for it answers with a query instead.
    async fn has_due_work(&self) -> Result<bool> {
        let now = jiff::Timestamp::now();
        Ok(self
            .export_work()
            .await?
            .iter()
            .any(|work| match work.record.state {
                WorkState::Pending => work.record.not_before <= now,
                WorkState::Claimed => true,
                _ => false,
            }))
    }

    /// Every stored piece of work with its payload, to carry to another store.
    async fn export_work(&self) -> Result<Vec<WorkSnapshot>>;

    /// Store exported work as [`WorkSnapshot::at_rest`] gives it. Returns
    /// `false`, writing nothing, when work with its id already exists.
    async fn import_work(&self, work: &WorkSnapshot) -> Result<bool>;
}
