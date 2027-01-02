// SPDX-License-Identifier: AGPL-3.0-only
//! Grant store capability: the state an authorization server keeps for its
//! authenticated accounts: sessions, authorization codes and refresh token
//! families, with their atomic transitions. `Owner` is the account type the
//! host authenticates; CE's is the local Profile.

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::Result;
use sid_core::models::{
    ApplicationSessionReport, AuthCodeRedemption, AuthorizationCode, BrowserSecretHash, Credential,
    MutationContext, NativePresented, NativeRotation, NativeRotationOutcome, RefreshToken,
    ReportOutcome, ReportedApplicationSession, Session, SessionEnd, SessionGrants, SessionId,
    SignInProof,
};
use uuid::Uuid;

#[async_trait]
pub trait GrantStore: Send + Sync {
    /// The authenticated account a session, code and refresh token belong to.
    type Owner: Send + Sync;

    /// Atomic session creation with concurrent limit enforcement.
    ///
    /// Session creation is serialized per owner, so two concurrent logins
    /// cannot both pass the limit check; an existing id is a `Conflict`.
    ///
    /// If `max_sessions` is 0, no limit is enforced.
    /// If the owner has `max_sessions` or more active sessions, the oldest are
    /// evicted (FIFO) to make room for the new one, with the sessions they
    /// authenticated; each evicted session owes what its end owes, with
    /// reason `SessionLimit`.
    ///
    /// With `proved_by`, the session commits only while what the sign-in
    /// proved still holds, checked in the same transaction and serialized
    /// against its change: a credential still active with the fence's data
    /// (a sign-in whose credential a reset replaced meanwhile gets
    /// `Error::Fenced` and stores nothing; a reset committing after the
    /// session ends it through its own revocation), an upstream account still
    /// linked to the session's owner by the fence's link, or a principal
    /// still assigned to that owner at the fence's revision. A store that
    /// keeps no upstream links or principals of its owners refuses such a
    /// proof with `Error::Fenced`, never ignores it.
    ///
    /// Returns the list of evicted session IDs (empty if under limit or unlimited).
    async fn create_session_atomic(
        &self,
        session: &Session<Self::Owner>,
        max_sessions: u32,
        proved_by: Option<SignInProof<'_>>,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>>;

    /// Complete a sign-in's pending second-factor context `pending` into
    /// `session`, stored as [`Self::create_session_atomic`] stores one, in
    /// the same transaction that ends `pending` (owing what `end` names):
    /// the session commits only while `pending` exists. Of concurrent
    /// completions one commits; when something ended `pending` first (its
    /// completion, a reset ending the owner's sessions), `Error::Fenced` and
    /// nothing is stored.
    ///
    /// With `binds`, the credential the completion registers (a passkey
    /// whose binding a single-use code in `ctx` pays for) is stored in the
    /// same transaction: the credential, the spend and the session commit
    /// together or none of them. It must be the session owner's.
    ///
    /// A pending context takes no place under the limit, here or in
    /// [`Self::create_session_atomic`]: it is neither counted nor evicted.
    #[allow(clippy::too_many_arguments)]
    async fn complete_pending_session(
        &self,
        pending: SessionId,
        end: &SessionEnd,
        session: &Session<Self::Owner>,
        max_sessions: u32,
        proved_by: Option<SignInProof<'_>>,
        binds: Option<&Credential<Self::Owner>>,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>>;

    /// Get a session by ID.
    async fn get_session(&self, id: SessionId) -> Result<Option<Session<Self::Owner>>>;

    /// The session a browser signed in with, by the hash of its cookie's
    /// secret; expiry and revocation are the caller's to check.
    async fn get_session_by_browser_secret(
        &self,
        hash: &BrowserSecretHash,
    ) -> Result<Option<Session<Self::Owner>>>;

    /// Every session `owner` holds, expired ones included (what is current
    /// is the caller's to check), newest first.
    async fn list_sessions(&self, owner: &Self::Owner) -> Result<Vec<Session<Self::Owner>>>;

    /// Record a site's report of one of its local application sessions under
    /// session `report.session_id`, in one transaction serialized against
    /// that session's end and other reports of the same local session:
    ///
    /// - the session live and given to `report.client_id`: the local session
    ///   is stored under it with its owner; a stored sign-out is final (a
    ///   later report of any kind is `Unchanged`), a sign-out replaces a
    ///   sign-in, and a repeated sign-in is recorded only when observed later
    ///   than the stored one (otherwise `Unchanged`);
    /// - the session ended, with this exact local session stored for the
    ///   client: a sign-out finalizes it, a sign-in is `SessionEnded`;
    /// - otherwise (another client's session, or nothing stored for the
    ///   client): `NotFound`, and nothing changes.
    ///
    /// Stored reports outlive the session's end until `session_expires_at`
    /// plus the logout delivery window, so its termination stays readable.
    async fn report_application_session(
        &self,
        report: &ApplicationSessionReport,
        ctx: MutationContext,
    ) -> Result<ReportOutcome>;

    /// Every stored report of `owner`'s sessions, ended sessions' included,
    /// newest received first.
    async fn list_application_sessions(
        &self,
        owner: &Self::Owner,
    ) -> Result<Vec<ReportedApplicationSession<Self::Owner>>>;

    /// Restore `report` exactly as exported, whether or not its session is
    /// still stored. Returns `false`, writing nothing, when it is already
    /// stored as given; a different report under the same session, client
    /// and local reference is `Conflict` and nothing is written.
    async fn import_application_session(
        &self,
        _report: &ReportedApplicationSession<Self::Owner>,
        _ctx: MutationContext,
    ) -> Result<bool> {
        Err(sid_core::Error::Unavailable(
            "this store does not import reported sessions".into(),
        ))
    }

    /// Record activity on session `id` at `at`; last activity only moves
    /// forward. An unknown session is left alone.
    async fn touch_session(&self, id: SessionId, at: Timestamp) -> Result<()>;

    /// Delete a session by ID and the sessions it authenticated
    /// (`authenticated_by`), returning the ids of every session ended. In
    /// one transaction: their refresh tokens end with them and what each
    /// ended session owes under `end` commits with the deletion; on failure
    /// nothing changes. Deleting a session that is already gone ends and
    /// owes nothing.
    async fn delete_session(
        &self,
        id: SessionId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>>;

    /// Get a refresh token by its hash.
    async fn get_refresh_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<RefreshToken<Self::Owner>>>;

    /// Revoke all refresh tokens for a session. Returns count revoked.
    async fn revoke_refresh_tokens_by_session(
        &self,
        session_id: SessionId,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// Revoke every refresh token of a rotation family, including those still
    /// inside a grace window, so none of them can be used again. Returns the
    /// count changed. Used when a rotated token is reused (theft).
    async fn revoke_refresh_tokens_by_family(
        &self,
        family_id: Uuid,
        ctx: MutationContext,
    ) -> Result<u64>;

    /// Rotate a refresh token in one transaction: `old_id` is marked replaced
    /// by `new` (revoked, usable until `grace_expires_at` for a client retry,
    /// an existing grace window is kept) and `new` is stored. Returns `false`,
    /// writing nothing, when `old_id` is neither active nor inside its grace
    /// window (expired, or revoked by sign-out or theft meanwhile).
    async fn rotate_refresh_token(
        &self,
        old_id: Uuid,
        new: &RefreshToken<Self::Owner>,
        grace_expires_at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool>;

    /// The generation the credential hashed to `hash` belongs to, whatever
    /// its state; expiry is the caller's to check.
    async fn native_generation_by_credential(
        &self,
        _hash: &[u8],
    ) -> Result<Option<NativePresented>> {
        Err(sid_core::Error::Unavailable(
            "native sessions are unsupported by this store".into(),
        ))
    }

    /// Commit `rotation` in one transaction, serialized against every other
    /// rotation of the presented generation and against its session's end:
    /// a current generation of a live session rotates into the successor,
    /// whose credentials are stored, and keeps the sealed result for a retry
    /// of the same exchange until `redeliver_until` (`Rotated`). The
    /// successor rotating in turn drops its predecessor's sealed result.
    /// A generation this exchange already rotated, inside its window and
    /// with its successor still current, answers its sealed result
    /// (`Redeliver`) and writes nothing; any other rotated generation is
    /// `Retired`; a session ended or expired is `Ended`.
    async fn rotate_native_generation(
        &self,
        _rotation: NativeRotation<'_>,
        _ctx: MutationContext,
    ) -> Result<NativeRotationOutcome> {
        Err(sid_core::Error::Unavailable(
            "native sessions are unsupported by this store".into(),
        ))
    }

    /// Every grant session `id` holds, as stored: its refresh tokens, the
    /// authorization codes it authorized and its native generations, revoked,
    /// used and expired ones included.
    async fn export_session_grants(&self, _id: SessionId) -> Result<SessionGrants<Self::Owner>> {
        Err(sid_core::Error::Unavailable(
            "this store does not export its grants".into(),
        ))
    }

    /// Restore `grants` of a stored session exactly as exported, in one
    /// transaction. Returns `false`, writing nothing, when every record is
    /// already stored as given; a different record under the same key is
    /// `Conflict` and nothing is written.
    async fn import_session_grants(
        &self,
        _grants: &SessionGrants<Self::Owner>,
        _ctx: MutationContext,
    ) -> Result<bool> {
        Err(sid_core::Error::Unavailable(
            "this store does not import grants".into(),
        ))
    }

    /// Insert an authorization code; an existing code hash is `Conflict`.
    async fn create_auth_code(
        &self,
        code: &AuthorizationCode<Self::Owner>,
        ctx: MutationContext,
    ) -> Result<()>;

    /// Get an authorization code by its hash.
    async fn get_auth_code_by_hash(
        &self,
        code_hash: &[u8],
    ) -> Result<Option<AuthorizationCode<Self::Owner>>>;

    /// Redeem an authorization code exactly once (RFC 6749 §4.1.2).
    ///
    /// In one transaction: mark the code used only if it is not used yet, bind
    /// it to `session`, and store `session` and `refresh_token`. Of any number
    /// of concurrent redemptions exactly one gets `Redeemed`; the others get
    /// `AlreadyRedeemed` with the first redemption's session and store nothing.
    ///
    /// When `session` names an invitation, the same transaction records its
    /// acceptance by the session's holder, once, if the invite still admits
    /// it (`Invite::admits_acceptance`); otherwise the redemption stands and
    /// no acceptance is recorded. A store that keeps no invites refuses such
    /// a session.
    async fn redeem_auth_code(
        &self,
        code_hash: &[u8],
        session: &Session<Self::Owner>,
        refresh_token: &RefreshToken<Self::Owner>,
        ctx: MutationContext,
    ) -> Result<AuthCodeRedemption>;
}
