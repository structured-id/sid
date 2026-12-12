// SPDX-License-Identifier: AGPL-3.0-only
//! Revocation cascade engine (CE).
//!
//! Orchestrates synchronous cascade revocation of dependent entities.
//! CE implements Level 1 (single entity) with Tier 1 (immediate) + Tier 2 (fast) propagation.

use std::sync::Arc;

use sid_core::Result as SidResult;
use sid_core::models::{
    AuditEntry, CascadeTier, MutationContext, OperationCompletion, PatId, ProfileId, ProfileStatus,
    RevocationReason, RevocationRequest, RevocationTarget, SessionEnd, SessionId,
};
use sid_plugin::StorageBackend;
use sid_plugin::cache::CacheError;
use tracing::info;

use super::revocation_cache::RevocationCache;

/// A revocation applied in this process but not delivered to the others.
/// Reported after the rest of the cascade is done: revocation is idempotent,
/// so a retry of the operation delivers it.
fn propagated(unpropagated: Option<CacheError>) -> SidResult<()> {
    match unpropagated {
        None => Ok(()),
        Some(e) => Err(sid_core::Error::Internal(format!(
            "revocation not propagated to other processes: {e}"
        ))),
    }
}

/// How many times a revocation re-reads a profile changed concurrently
/// (a rename, another status write) before reporting the conflict.
const REVOCATION_ATTEMPTS: usize = 3;

/// The audit entry of sessions ended by a profile's revocation.
fn cascade_audit(profile_id: ProfileId) -> AuditEntry {
    AuditEntry::system("session.cascade_delete", profile_id.to_string())
}

/// Orchestrates cascade revocation of dependent entities when a parent entity is revoked.
///
/// Cascade tiers (CE):
/// - Tier 1 (Immediate): Sessions, active tokens — sub-second via in-memory cache + DB.
/// - Tier 2 (Fast): Credentials, PATs, machine user credentials — seconds via DB.
///
/// Every ended session owes its client a back-channel logout and a
/// `sid.session.revoked.v1` event naming the reason and the actor; storage
/// commits that work with the session's deletion and a worker delivers it, so
/// a slow or failing RP never blocks or undoes the revocation.
pub struct RevocationCascadeService {
    storage: Arc<dyn StorageBackend>,
    revocation_cache: Arc<RevocationCache>,
}

impl RevocationCascadeService {
    pub fn new(storage: Arc<dyn StorageBackend>, revocation_cache: Arc<RevocationCache>) -> Self {
        Self {
            storage,
            revocation_cache,
        }
    }

    /// Revoke a profile: move it to `status`, which refuses every sign-in,
    /// where its lifecycle allows (a closing, closed or held one keeps its
    /// own state), and
    /// end what it holds (its sessions with the back-channel logout each
    /// owes, its PATs, credentials and consents) in one storage transition,
    /// then stop the ended sessions' access tokens in every process. The
    /// revoked records are kept by status. A concurrent change of the profile
    /// is read again and the revocation applied over it. The commit owes the
    /// revocation's `sid.revocation.executed.v1` event and writes `audit`,
    /// the initiator's entry under the authority it acted on, naming the
    /// same revocation; a keyed command's `completion` records what it
    /// ended, so its retry answers the same and revokes nothing again.
    pub async fn revoke_profile(
        &self,
        profile_id: ProfileId,
        status: ProfileStatus,
        reason: RevocationReason,
        audit: AuditEntry,
        completion: Option<OperationCompletion>,
    ) -> SidResult<RevocationRequest> {
        debug_assert!(!status.can_authenticate(), "a revocation ends sign-in");
        let initiated_by = audit.actor_id.clone();
        let initiated_by = initiated_by.as_str();
        let mut req = RevocationRequest::new(
            RevocationTarget::Profile,
            profile_id.to_string(),
            reason,
            initiated_by,
        );
        let end = SessionEnd::new(reason, initiated_by);
        let mut revoked = None;
        for _ in 0..REVOCATION_ATTEMPTS {
            let mut profile = self
                .storage
                .get_profile(profile_id)
                .await?
                .ok_or_else(|| sid_core::Error::NotFound(format!("profile {profile_id}")))?;
            // The profile moves to `status` where its lifecycle allows it (in
            // use, suspended, or with a pending closure). A closed account
            // keeps its state on its way to erasure, and a held one keeps its
            // hold (`transition_to` refuses both), so revoking access neither
            // reactivates an account nor lifts a litigation freeze; the
            // cascade below ends its access either way.
            if let Ok(next) = profile.status.transition_to(status) {
                profile.status = next;
            }
            profile.updated_at = jiff::Timestamp::now();
            let mut ctx = MutationContext::from(audit.clone());
            if let Some(completion) = &completion {
                ctx = ctx.with_operation(completion.clone());
            }
            revoked = self
                .storage
                .revoke_profile(&profile, &end, initiated_by, ctx)
                .await?;
            if revoked.is_some() {
                break;
            }
        }
        let revoked = revoked.ok_or_else(|| {
            sid_core::Error::Conflict(format!("profile {profile_id} kept changing"))
        })?;

        let mut unpropagated = None;
        for session in &revoked.sessions {
            if let Err(e) = self
                .revocation_cache
                .revoke_session(session.id.to_string())
                .await
            {
                unpropagated.get_or_insert(e);
            }
            req.add_cascade(
                RevocationTarget::Session,
                session.id.to_string(),
                CascadeTier::Immediate,
            );
        }
        for (target, count) in [
            (RevocationTarget::Pat, revoked.pats),
            (RevocationTarget::Credential, revoked.credentials),
            (RevocationTarget::Consent, revoked.consents),
        ] {
            for _ in 0..count {
                req.add_cascade(target, format!("profile:{profile_id}"), CascadeTier::Fast);
            }
        }
        propagated(unpropagated)?;

        req.complete();
        info!(
            profile_id = %profile_id,
            total_revoked = req.total_revoked(),
            "Profile revoked with cascade",
        );
        Ok(req)
    }

    /// End every signed-in use of a profile: its sessions (with their refresh
    /// and access tokens), its PATs, and the sessions RPs hold through
    /// back-channel logout. What the profile signs in with (credentials) and
    /// its consents are kept, so a suspended profile can be reactivated; the
    /// ended sessions and tokens are not restored by reactivation.
    pub async fn end_access(
        &self,
        profile_id: ProfileId,
        reason: RevocationReason,
        initiated_by: &str,
    ) -> SidResult<RevocationRequest> {
        let mut req = RevocationRequest::new(
            RevocationTarget::Profile,
            profile_id.to_string(),
            reason,
            initiated_by,
        );
        let end = SessionEnd::new(reason, initiated_by);
        let unpropagated = self
            .end_sessions(&mut req, profile_id, &end, cascade_audit(profile_id))
            .await?;
        self.revoke_pats(&mut req, profile_id, initiated_by).await?;
        propagated(unpropagated)?;
        req.complete();
        info!(
            profile_id = %profile_id,
            total_revoked = req.total_revoked(),
            "Profile access ended",
        );
        Ok(req)
    }

    /// End every session of a profile, recorded under `audit`: its access and
    /// refresh tokens stop and every RP it signed in to is sent a
    /// back-channel logout. Its PATs and credentials are kept.
    pub async fn revoke_sessions(
        &self,
        profile_id: ProfileId,
        reason: RevocationReason,
        initiated_by: &str,
        ctx: MutationContext,
    ) -> SidResult<RevocationRequest> {
        let mut req = RevocationRequest::new(
            RevocationTarget::Profile,
            profile_id.to_string(),
            reason,
            initiated_by,
        );
        let end = SessionEnd::new(reason, initiated_by);
        let unpropagated = self.end_sessions(&mut req, profile_id, &end, ctx).await?;
        propagated(unpropagated)?;
        req.complete();
        Ok(req)
    }

    /// Delete every session of the profile with its refresh tokens; the
    /// storage commits what each ended session owes under `end` (its client's
    /// back-channel logout, the revoked event) with the deletion. Then revoke
    /// them in the revocation cache (their access tokens stop at once).
    async fn end_sessions(
        &self,
        req: &mut RevocationRequest,
        profile_id: ProfileId,
        end: &SessionEnd,
        ctx: impl Into<MutationContext>,
    ) -> SidResult<Option<CacheError>> {
        let sessions = self
            .storage
            .delete_sessions_by_profile(profile_id, end, ctx.into())
            .await?;

        let mut unpropagated = None;
        for session in &sessions {
            if let Err(e) = self
                .revocation_cache
                .revoke_session(session.id.to_string())
                .await
            {
                unpropagated.get_or_insert(e);
            }
            req.add_cascade(
                RevocationTarget::Session,
                session.id.to_string(),
                CascadeTier::Immediate,
            );
        }
        info!(
            profile_id = %profile_id,
            deleted_sessions = sessions.len(),
            "Cascade: deleted sessions for profile",
        );
        Ok(unpropagated)
    }

    /// Revoke every active PAT of the profile (one conditional update).
    async fn revoke_pats(
        &self,
        req: &mut RevocationRequest,
        profile_id: ProfileId,
        initiated_by: &str,
    ) -> SidResult<()> {
        let pat_count = self
            .storage
            .revoke_active_pats_by_profile(
                profile_id,
                initiated_by,
                AuditEntry::system("pat.cascade_revoke", profile_id.to_string()).into(),
            )
            .await?;

        if pat_count > 0 {
            for _ in 0..pat_count {
                req.add_cascade(
                    RevocationTarget::Pat,
                    format!("profile:{profile_id}"),
                    CascadeTier::Fast,
                );
            }
            info!(
                profile_id = %profile_id,
                revoked_pats = pat_count,
                "Cascade: revoked active PATs for profile",
            );
        }
        Ok(())
    }

    /// Revoke a single session with its refresh tokens, audited as `action`
    /// and committed for `purpose`, and the sessions it authenticated. Each
    /// deleted session owes its client a back-channel logout. A holder ending
    /// its own issued credential (its logout, its client's revocation) keeps
    /// doing so under maintenance; ending another's session is a change.
    ///
    /// Cascade order:
    /// 1. Revoke session in in-memory cache (immediate).
    /// 2. End the session and its dependents in storage, one transition: their
    ///    refresh tokens and what they owe end with them, or nothing changes.
    /// 3. Revoke the dependents in the cache.
    pub async fn revoke_session(
        &self,
        session_id: SessionId,
        reason: RevocationReason,
        initiated_by: &str,
        action: &str,
        purpose: sid_core::models::MutationPurpose,
    ) -> SidResult<RevocationRequest> {
        let mut req = RevocationRequest::new(
            RevocationTarget::Session,
            session_id.to_string(),
            reason,
            initiated_by,
        );

        // 1. Revocation cache (immediate, then every other process).
        let unpropagated = self
            .revocation_cache
            .revoke_session(session_id.to_string())
            .await
            .err();

        // 2. End the session, the sessions it authenticated and their refresh
        //    tokens in one storage transition, with what they owe.
        //    A session's refresh tokens are part of its end, so the report
        //    names the sessions only, as a profile's revocation does.
        let ended = self
            .storage
            .delete_session(
                session_id,
                &SessionEnd::new(reason, initiated_by),
                MutationContext::from(AuditEntry::system(action, session_id.to_string()))
                    .for_purpose(purpose),
            )
            .await?;

        // 3. The dependents' access tokens stop too.
        let mut unpropagated = unpropagated;
        for dependent in ended.into_iter().filter(|id| *id != session_id) {
            if let Err(e) = self
                .revocation_cache
                .revoke_session(dependent.to_string())
                .await
            {
                unpropagated.get_or_insert(e);
            }
            req.add_cascade(
                RevocationTarget::Session,
                dependent.to_string(),
                CascadeTier::Immediate,
            );
        }
        propagated(unpropagated)?;

        req.complete();
        Ok(req)
    }

    /// Remove device `device_id` and end every session bound to it, recorded
    /// under `ctx`: each owes its back-channel logout and its access tokens
    /// stop in every process. Returns how many sessions ended.
    pub async fn remove_device(
        &self,
        device_id: sid_core::models::DeviceId,
        reason: RevocationReason,
        initiated_by: &str,
        ctx: MutationContext,
    ) -> SidResult<usize> {
        let ended = self
            .storage
            .delete_device(device_id, &SessionEnd::new(reason, initiated_by), ctx)
            .await?;
        self.stop_sessions(&ended).await?;
        info!(device_id = %device_id, ended = ended.len(), "Device sessions revoked");
        Ok(ended.len())
    }

    /// End every session issued to OAuth client `client_id` (an application's
    /// revocation), recorded under `ctx`: each owes its back-channel logout
    /// and its access tokens stop in every process. Returns how many ended.
    pub async fn revoke_client_sessions(
        &self,
        client_id: &str,
        reason: RevocationReason,
        initiated_by: &str,
        ctx: MutationContext,
    ) -> SidResult<usize> {
        let ended = self
            .storage
            .delete_sessions_by_client(client_id, &SessionEnd::new(reason, initiated_by), ctx)
            .await?;
        self.stop_sessions(&ended).await?;
        info!(client_id, ended = ended.len(), "Client sessions revoked");
        Ok(ended.len())
    }

    /// End every session of the installation, recorded under `ctx`: each owes
    /// its back-channel logout and its access tokens stop in every process.
    /// Returns how many ended.
    pub async fn revoke_all_sessions(
        &self,
        reason: RevocationReason,
        initiated_by: &str,
        ctx: MutationContext,
    ) -> SidResult<usize> {
        let ended = self
            .storage
            .delete_all_sessions(&SessionEnd::new(reason, initiated_by), ctx)
            .await?;
        self.stop_sessions(&ended).await?;
        info!(ended = ended.len(), "Every session revoked");
        Ok(ended.len())
    }

    /// Stop the access tokens of `ended` sessions in every process. Every
    /// session is tried; a failure is reported after the rest, as a retry of
    /// the idempotent revocation delivers it.
    async fn stop_sessions(&self, ended: &[sid_core::models::Session]) -> SidResult<()> {
        let mut unpropagated = None;
        for session in ended {
            if let Err(e) = self
                .revocation_cache
                .revoke_session(session.id.to_string())
                .await
            {
                unpropagated.get_or_insert(e);
            }
        }
        propagated(unpropagated)
    }

    /// Revoke a single PAT. Leaf node — no cascade.
    pub async fn revoke_pat(
        &self,
        pat_id: PatId,
        initiated_by: &str,
    ) -> SidResult<RevocationRequest> {
        let mut req = RevocationRequest::new(
            RevocationTarget::Pat,
            pat_id.to_string(),
            RevocationReason::UserRequested,
            initiated_by,
        );

        self.storage
            .revoke_pat(
                pat_id,
                initiated_by,
                AuditEntry::system("pat.revoke", pat_id.to_string()).into(),
            )
            .await?;

        req.complete();
        Ok(req)
    }
}

#[cfg(test)]
mod tests;
