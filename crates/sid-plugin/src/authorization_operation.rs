// SPDX-License-Identifier: AGPL-3.0-only
//! The store of browser authorization operations awaiting or carrying the
//! user's consent decision (authz/consent-flow.md, decision, persistence and
//! continuation).
//!
//! Every transition is written over the state it was read in, so replicas
//! racing on one operation agree on one decision and at most one code. A
//! decision commits together with the consent it grants and its audit entry;
//! the code commits together with the operation's completion.

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::Result;
use sid_core::models::{
    AuthorizationCode, AuthorizationDecision, AuthorizationOperation, AuthorizationOperationId,
    CompletionOutcome, DecisionOutcome, MutationContext, SessionId,
};

/// The authorization operations of one installation.
#[async_trait]
pub trait AuthorizationOperationStore: Send + Sync {
    /// Hold a new operation awaiting consent. An existing id is `Conflict`:
    /// nothing is replaced.
    async fn create_authorization_operation(
        &self,
        operation: &AuthorizationOperation,
        ctx: MutationContext,
    ) -> Result<()>;

    /// The operation `id` names, in whatever state it is.
    async fn authorization_operation(
        &self,
        id: AuthorizationOperationId,
    ) -> Result<Option<AuthorizationOperation>>;

    /// Record `decision` for the operation at `revision`, decided through
    /// `session`, at `now`.
    ///
    /// Only an operation of that session, awaiting consent, unexpired and at
    /// that revision takes a decision; it then moves to approved or denied
    /// and its revision moves on. An approval, in the same commit, makes the
    /// consent of the operation's Profile to its client active and grants the
    /// operation's scopes for its resource and the chosen claims; a denial
    /// grants nothing and changes no earlier consent. `ctx` commits only with
    /// a recorded decision.
    ///
    /// An approval commits only while the selected Profile and its primary
    /// contacts, read in the same commit and held unchanged until it ends,
    /// still give `shown`, the values the holder reviewed
    /// ([`AuthorizationOperation::shown`]); otherwise it is
    /// [`DecisionOutcome::Stale`] and nothing is written. It also commits
    /// only while the operation's client exists and is active, read in the
    /// same commit and held against a concurrent change: an approval for a
    /// client disabled after the review is [`DecisionOutcome::NotFound`] and
    /// grants nothing. A denial grants nothing and does not read the client.
    ///
    /// An approval commits only while the holder's consent to the client,
    /// read in the same commit and held until it ends, is still `held`, the
    /// consent the review was built on ([`ConsentRecord::same_state`], or
    /// still absent for `None`); otherwise it is [`DecisionOutcome::Stale`]
    /// and nothing is written. A disconnect or a revoked claim committed
    /// after the review is never undone by a delayed approval; a new review
    /// reads the consent as it is now and may grant again.
    ///
    /// [`ConsentRecord::same_state`]: sid_core::models::ConsentRecord::same_state
    ///
    /// The same decision repeated for the revision it was recorded at answers
    /// [`DecisionOutcome::Replayed`] and writes nothing, without reading the
    /// Profile again; another decision, or another revision, is
    /// [`DecisionOutcome::Conflict`]; an operation that is gone, expired or
    /// another session's is [`DecisionOutcome::NotFound`].
    ///
    /// An approval carrying `replacement` commits, in the same commit, that
    /// sealed snapshot as the approved disclosure of the operation's Profile
    /// for its recipient, one revision on, decided by this operation. It
    /// commits only while that disclosure is still at the revision the
    /// review was built on; otherwise it is [`DecisionOutcome::Stale`] and
    /// nothing is written. A denial carries none and changes no disclosure.
    #[allow(clippy::too_many_arguments)]
    async fn decide_authorization_operation(
        &self,
        id: AuthorizationOperationId,
        session: SessionId,
        revision: u64,
        decision: &AuthorizationDecision,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        held: Option<&sid_core::models::ConsentRecord>,
        replacement: Option<&sid_core::models::binding_disclosure::BindingDisclosureReplacement>,
        now: Timestamp,
        ctx: MutationContext,
    ) -> Result<DecisionOutcome>;

    /// Commit `replacement` as the approved disclosure of `profile` for its
    /// recipient, one revision on, decided by `decided_by`, a holder's
    /// decision its owner verified outside this issuer's authorization
    /// operations, with `ctx` in the same commit. It commits only while that
    /// disclosure is at the revision the review was built on and every value
    /// in `shown` (each reviewed claim as the holder saw it, none for one
    /// without a value) still holds under the commit; the same decision that
    /// already committed exactly the next revision answers
    /// [`DisclosureCommit::Replayed`] before any value is compared, any other
    /// state [`DisclosureCommit::Stale`], and nothing is written.
    ///
    /// [`DisclosureCommit::Replayed`]: sid_core::models::binding_disclosure::DisclosureCommit::Replayed
    /// [`DisclosureCommit::Stale`]: sid_core::models::binding_disclosure::DisclosureCommit::Stale
    async fn commit_binding_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
        replacement: &sid_core::models::binding_disclosure::BindingDisclosureReplacement,
        decided_by: sid_core::models::binding_disclosure::BindingDisclosureDecisionId,
        shown: &[(String, Option<sid_core::models::DisclosedValue>)],
        now: Timestamp,
        ctx: MutationContext,
    ) -> Result<sid_core::models::binding_disclosure::DisclosureCommit>;

    /// Keep `evidence.sealed`, the same approved snapshot with the source
    /// evidence signed for it since, as the approved disclosure of `profile`
    /// for `recipient`, with `ctx` in the same commit: only while that
    /// disclosure is still the evidence's revision and decision and still
    /// holds exactly its `expected` bytes. Its revision, decision and time
    /// stay as they were: the evidence of an approval is no new approval.
    /// `false`, writing nothing, once the disclosure was replaced or another
    /// keeper changed it: a late signing never changes a replacing snapshot,
    /// and of concurrent keepers one writes.
    async fn keep_binding_disclosure_evidence(
        &self,
        profile: sid_core::models::ProfileId,
        recipient: &sid_core::models::BindingScope,
        evidence: &sid_core::models::binding_disclosure::DisclosureEvidence<'_>,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// What the relationship of `profile` with `recipient` holds of its
    /// disclosure now: the approval in force, or the revision of one that
    /// ended, read together so a review is built on both; none before the
    /// first approval.
    async fn binding_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
        recipient: &sid_core::models::BindingScope,
    ) -> Result<Option<sid_core::models::binding_disclosure::BindingDisclosure>>;

    /// The approved disclosure in force for the relationship of `profile`
    /// with `recipient`; none before its holder approved one.
    async fn approved_binding_disclosure(
        &self,
        profile: sid_core::models::ProfileId,
        recipient: &sid_core::models::BindingScope,
    ) -> Result<Option<sid_core::models::binding_disclosure::ApprovedBindingDisclosure>> {
        Ok(self
            .binding_disclosure(profile, recipient)
            .await?
            .and_then(|held| held.into_approved()))
    }

    /// The claims that approval holds as reviewed without a value, with
    /// their request conditions, without its sealed snapshot: what deciding
    /// whether a request owes a review needs. Empty while none is in force.
    async fn approved_absent_claims(
        &self,
        profile: sid_core::models::ProfileId,
        recipient: &sid_core::models::BindingScope,
    ) -> Result<Vec<sid_core::models::consent::ClaimRequest>>;

    /// Every disclosure `profile` holds, in force or ended, by recipient
    /// (instance transfer).
    async fn binding_disclosures_of(
        &self,
        profile: sid_core::models::ProfileId,
    ) -> Result<Vec<sid_core::models::binding_disclosure::BindingDisclosure>>;

    /// Hold `disclosure` as moved from another installation, with its
    /// revision kept and its decision, or that it ended. `false` when that
    /// exact disclosure is already held; another one held for the same
    /// Profile and recipient is `Conflict` and nothing is written.
    async fn import_binding_disclosure(
        &self,
        disclosure: &sid_core::models::binding_disclosure::BindingDisclosure,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// Complete the decided operation `id` at the issuer, at `now`: an
    /// approved one stores `code` in the same commit (which must be given),
    /// a denied one stores nothing. Completes at most once: an operation
    /// already completed, expired, or never decided is
    /// [`CompletionOutcome::NotDecided`] and nothing is written. `ctx`
    /// commits only with the completion.
    async fn complete_authorization_operation(
        &self,
        id: AuthorizationOperationId,
        code: Option<&AuthorizationCode>,
        now: Timestamp,
        ctx: MutationContext,
    ) -> Result<CompletionOutcome>;
}
