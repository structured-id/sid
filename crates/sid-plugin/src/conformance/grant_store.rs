// SPDX-License-Identifier: AGPL-3.0-only
//! [`GrantStore`] scenarios: sessions, authorization codes and refresh token
//! families with their atomic transitions, for any account type. Every
//! scenario works on records it created under fresh keys, so a harness may run
//! them concurrently against one shared database.

use std::fmt::Debug;

use crate::conformance::days;
use async_trait::async_trait;
use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::Error;
use sid_core::models::session::{AuthLevel, Elevation};
use sid_core::models::{
    AuditEntry, AuthCodeRedemption, AuthorizationCode, BrowserCsrfToken, BrowserSecretHash,
    MutationContext, NativeExchange, NativeGeneration, NativeGenerationState, NativePresented,
    NativeRotation, NativeRotationOutcome, RefreshToken, ResourceId, RevocationReason, Session,
    SessionEnd, SessionGrants, SessionId,
};
use uuid::Uuid;

use crate::{CredentialStore, GrantStore};

/// What a backend's harness supplies to the scenarios.
#[async_trait]
pub trait GrantHarness: Send + Sync {
    /// The account type the backend stores sessions and grants for.
    type Owner: Clone + PartialEq + Debug + Send + Sync + 'static;

    fn store(&self) -> &dyn GrantStore<Owner = Self::Owner>;

    /// The same backend's credentials: a session's sign-in proved one.
    fn credentials(&self) -> &dyn CredentialStore<Owner = Self::Owner>;

    /// A new account the store accepts as an owner.
    async fn owner(&self) -> Self::Owner;

    /// A resource grants may be bound to.
    async fn resource(&self) -> ResourceId;
}

/// A backend that holds its owners' status beside their sessions, so a
/// session commits only while its owner can authenticate.
#[async_trait]
pub trait OwnerStatusHarness: GrantHarness {
    /// Suspend `owner` as an administrator does: it can no longer sign in.
    async fn suspend(&self, owner: &Self::Owner);
}

/// An owner suspended after the sign-in's last check and before its session
/// commits gets no session, with or without a session limit or the
/// credential the sign-in proved: the commit itself requires an owner that
/// can authenticate. Nothing is stored for the refused session.
pub async fn session_refused_once_its_owner_is_suspended<H: OwnerStatusHarness>(h: &H) {
    let owner = h.owner().await;
    let admitted = session(owner.clone());
    h.store()
        .create_session_atomic(&admitted, 0, None, ctx())
        .await
        .expect("an active owner signs in");

    h.suspend(&owner).await;
    for limit in [0, 3] {
        let late = session(owner.clone());
        let refused = h
            .store()
            .create_session_atomic(&late, limit, None, ctx())
            .await;
        assert!(
            matches!(refused, Err(Error::Fenced(_))),
            "limit {limit}: {refused:?}"
        );
        assert!(h.store().get_session(late.id).await.unwrap().is_none());
    }
}

/// A backend that commits grants under the installation's login-policy
/// epoch. Not every grant store can: one that cannot refuses every
/// login-policy fence, and a host that fences its policy runs on one that can.
#[async_trait]
pub trait LoginPolicyHarness: GrantHarness {
    /// Advance the installation's login-policy epoch, as a host's policy
    /// write does, and return the new epoch. The scenarios that call it
    /// expect a store of their own: no other scenario advances it meanwhile.
    async fn advance_login_policy(&self) -> i64;
}

/// A grant store whose owners are local Profiles holding principals: the
/// scenarios of a sign-in proved by a principal assignment run on it.
#[async_trait]
pub trait AssignmentHarness: GrantHarness<Owner = sid_core::models::ProfileId> {
    /// A trusted issuer's subject newly assigned to `owner`, as the sign-in
    /// reads its assignment.
    async fn assign(
        &self,
        owner: &sid_core::models::ProfileId,
    ) -> sid_core::models::PrincipalAssignmentFence;

    /// Release the assignment `fence` read, as retiring the association does.
    async fn release(&self, fence: &sid_core::models::PrincipalAssignmentFence);

    /// A new reference account for an admitted outside identity.
    async fn federated_owner(&self) -> sid_core::models::ProfileId;

    /// Keep `disclosure` for its reference account in place of `expected`.
    async fn keep(
        &self,
        disclosure: &sid_core::models::admitted_disclosure::AdmittedDisclosure,
        expected: Option<&sid_core::models::admitted_disclosure::AdmittedDisclosure>,
    );
}

fn ctx() -> MutationContext {
    AuditEntry::system("conformance", "grant_store").into()
}

fn end() -> SessionEnd {
    SessionEnd::new(RevocationReason::UserRequested, "conformance")
}

/// A time at millisecond precision, which every store keeps.
fn ms(time: Timestamp) -> Timestamp {
    crate::conformance::trunc(time, jiff::Unit::Millisecond)
}

/// A new session of `owner`, its times at the precision every store keeps.
fn session<O>(owner: O) -> Session<O> {
    let mut session = Session::new(owner, None, Timestamp::now() + Duration::from_hours(1));
    session.authenticated_at = ms(session.authenticated_at);
    session.created_at = ms(session.created_at);
    session.expires_at = ms(session.expires_at);
    session
}

/// A hash no other scenario on the same database uses.
fn browser_secret() -> BrowserSecretHash {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    BrowserSecretHash::from_bytes(bytes)
}

/// A code `owner` authorized for `resource` from a stored, stepped-up MFA
/// session, whose authentication the code carries: a code is authorized by a
/// session that exists.
async fn code<H: GrantHarness>(
    h: &H,
    owner: H::Owner,
    resource: ResourceId,
) -> AuthorizationCode<H::Owner> {
    let mut authorizing = session(owner.clone());
    authorizing.authenticated_at = ms(Timestamp::now() - Duration::from_mins(20));
    authorizing.amr = vec!["pwd".into(), "otp".into(), "mfa".into()];
    authorizing.assurance_level = AuthLevel::Standard;
    authorizing.elevation = Some(Elevation {
        level: AuthLevel::Elevated,
        until: ms(Timestamp::now() + Duration::from_mins(10)),
    });
    h.store()
        .create_session_atomic(&authorizing, 0, None, ctx())
        .await
        .unwrap();
    AuthorizationCode {
        code_hash: Uuid::now_v7().as_bytes().to_vec(),
        profile_id: owner,
        client_id: "conformance-client".into(),
        redirect_uri: "https://app.sid.example.com/callback".into(),
        scopes: vec!["openid".into()],
        resource,
        code_challenge: Some("challenge".into()),
        nonce: Some("n-0S6_WzA2Mj".into()),
        authentication: authorizing.grant_authentication(),
        expires_at: Timestamp::now() + Duration::from_mins(5),
        created_at: Timestamp::now(),
        used: false,
        session_id: None,
        // The holder's proof made for its sign-in: bytes kept as given.
        presentation: Some(br#"{"payload":"e30","signatures":[]}"#.to_vec()),
        // The issuing site received with it, in order, each certificate whole.
        issuer_site: Some(sid_core::models::SiteEnrollment {
            certificate: vec![0x30, 0x01, 0x07],
            chain: vec![vec![0x30, 0x00], vec![0x30, 0x01, 0x09]],
        }),
        // And that site's statement of the invitation it delivered.
        invitation_confirmation: Some(sid_core::models::InvitationConfirmation::Site(
            br#"{"payload":"e30","signatures":[]}"#.to_vec(),
        )),
        own_use: Some(crate::conformance::own_use()),
        // Only a store that keeps invites takes one: see the storage contract.
        invitation: None,
    }
}

/// A refresh token of `family` for `session`.
fn refresh<O: Clone>(session: &Session<O>, family: Uuid, resource: ResourceId) -> RefreshToken<O> {
    RefreshToken {
        id: Uuid::now_v7(),
        token_hash: Uuid::now_v7().as_bytes().to_vec(),
        session_id: session.id,
        profile_id: session.profile_id.clone(),
        client_id: "conformance-client".into(),
        scopes: vec!["openid".into()],
        resource,
        expires_at: Timestamp::now() + days(30),
        created_at: Timestamp::now(),
        revoked: false,
        replaced_by: None,
        family_id: family,
        grace_expires_at: None,
        dpop_jkt: None,
    }
}

async fn exists<H: GrantHarness>(h: &H, id: SessionId) -> bool {
    h.store().get_session(id).await.unwrap().is_some()
}

async fn stored_refresh<H: GrantHarness>(
    h: &H,
    token: &RefreshToken<H::Owner>,
) -> Option<RefreshToken<H::Owner>> {
    h.store()
        .get_refresh_token_by_hash(&token.token_hash)
        .await
        .unwrap()
}

/// `session` stored with `token` through a code redemption, the way grants
/// store refresh tokens.
async fn redeemed<H: GrantHarness>(
    h: &H,
    session: &Session<H::Owner>,
    token: &RefreshToken<H::Owner>,
) {
    let code = code(h, session.profile_id.clone(), token.resource).await;
    h.store().create_auth_code(&code, ctx()).await.unwrap();
    assert_eq!(
        h.store()
            .redeem_auth_code(&code.code_hash, session, token, ctx())
            .await
            .unwrap(),
        AuthCodeRedemption::Redeemed
    );
}

/// `owner`'s stored password holding `data`.
async fn stored_password<H: GrantHarness>(
    h: &H,
    owner: H::Owner,
    data: &[u8],
) -> sid_core::models::Credential<H::Owner> {
    use sid_core::models::{Credential, CredentialData, CredentialType};
    let password = Credential::new(
        owner,
        CredentialType::Opaque,
        CredentialData::new(data.to_vec()),
        None,
    );
    h.credentials()
        .create_credential(&password, ctx())
        .await
        .unwrap();
    password
}

fn fence(id: sid_core::models::CredentialId, data: &[u8]) -> sid_core::models::CredentialFence {
    sid_core::models::CredentialFence {
        id,
        data: sid_core::models::CredentialData::new(data.to_vec()),
    }
}

/// A sign-in that proved `fence`.
fn proof(fence: &sid_core::models::CredentialFence) -> Option<sid_core::models::SignInProof<'_>> {
    Some(sid_core::models::SignInProof::Credential(fence))
}

/// A sign-in proved with a password that a reset replaced before the session
/// committed creates no session, with or without a session limit: the session
/// insert requires the exact credential the sign-in used to be current. The
/// replacement password and an unchanged one still sign in.
pub async fn session_refused_after_its_password_changed<H: GrantHarness>(h: &H) {
    use sid_core::models::CredentialData;
    let owner = h.owner().await;
    let before = b"record-before-reset";
    let after = b"record-after-reset";
    let password = stored_password(h, owner.clone(), before).await;
    // The sign-in's last credential check passes.
    assert!(
        h.credentials()
            .mark_credential_used(password.id, ctx())
            .await
            .unwrap()
    );
    // A reset commits before the session does.
    let mut replaced = password.clone();
    replaced.data = CredentialData::new(after.to_vec());
    assert!(
        h.credentials()
            .change_password(password.id, before, &replaced, None, ctx())
            .await
            .unwrap()
    );

    for limit in [0, 5] {
        let late = session(owner.clone());
        let refused = h
            .store()
            .create_session_atomic(&late, limit, proof(&fence(password.id, before)), ctx())
            .await;
        assert!(
            matches!(refused, Err(Error::Fenced(_))),
            "limit {limit}: {refused:?}"
        );
        assert!(!exists(h, late.id).await, "limit {limit}: a session exists");

        // A sign-in with the replacement password commits its session.
        let current = session(owner.clone());
        h.store()
            .create_session_atomic(&current, limit, proof(&fence(password.id, after)), ctx())
            .await
            .unwrap();
        assert!(exists(h, current.id).await, "limit {limit}");
    }

    // An unchanged password signs in; a revoked one does not.
    let other = h.owner().await;
    let kept = stored_password(h, other.clone(), b"kept-record").await;
    let signed_in = session(other.clone());
    h.store()
        .create_session_atomic(&signed_in, 0, proof(&fence(kept.id, b"kept-record")), ctx())
        .await
        .unwrap();
    // A passkey keeps the account usable, so the password can be revoked.
    let passkey = sid_core::models::Credential::new(
        other.clone(),
        sid_core::models::CredentialType::WebAuthn,
        CredentialData::new(b"passkey".to_vec()),
        None,
    );
    h.credentials()
        .create_credential(&passkey, ctx())
        .await
        .unwrap();
    assert_eq!(
        h.credentials()
            .revoke_credential(kept.id, ctx())
            .await
            .unwrap(),
        sid_core::models::CredentialRevocation::Revoked
    );
    let revoked = session(other);
    assert!(matches!(
        h.store()
            .create_session_atomic(&revoked, 0, proof(&fence(kept.id, b"kept-record")), ctx())
            .await,
        Err(Error::Fenced(_))
    ));
    assert!(!exists(h, revoked.id).await);
}

/// A fence names a credential of the session's own owner: another owner's
/// current password admits no session.
pub async fn session_fence_is_the_owners_credential<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let stranger = h.owner().await;
    let theirs = stored_password(h, stranger, b"their-record").await;
    let mine = session(owner);
    assert!(matches!(
        h.store()
            .create_session_atomic(&mine, 0, proof(&fence(theirs.id, b"their-record")), ctx())
            .await,
        Err(Error::Fenced(_))
    ));
    assert!(!exists(h, mine.id).await);
}

/// A reset racing sign-ins: every session that committed was proved by the
/// password that was current then, so after the reset none proved by the old
/// password exists unless it committed before the reset (whose revocation
/// ends it); none commits after.
pub async fn session_fence_serializes_with_a_reset<H: GrantHarness>(h: &H) {
    use sid_core::models::CredentialData;
    let owner = h.owner().await;
    let before = b"racing-before";
    let password = stored_password(h, owner.clone(), before).await;
    let mut replaced = password.clone();
    replaced.data = CredentialData::new(b"racing-after".to_vec());

    let stale = fence(password.id, before);
    let sessions: Vec<_> = (0..6).map(|_| session(owner.clone())).collect();
    let creates = sessions
        .iter()
        .map(|s| h.store().create_session_atomic(s, 0, proof(&stale), ctx()));
    let reset = h
        .credentials()
        .change_password(password.id, before, &replaced, None, ctx());
    let (created, reset) = tokio::join!(futures::future::join_all(creates), reset);
    assert!(reset.unwrap(), "the reset applies");
    for (s, outcome) in sessions.iter().zip(created) {
        match outcome {
            Ok(_) => assert!(exists(h, s.id).await),
            Err(Error::Fenced(_)) => assert!(!exists(h, s.id).await),
            Err(e) => panic!("{e:?}"),
        }
    }
    // After the reset committed, the old password admits nothing.
    let late = session(owner);
    assert!(matches!(
        h.store()
            .create_session_atomic(&late, 0, proof(&stale), ctx())
            .await,
        Err(Error::Fenced(_))
    ));
}

/// A password's revocation racing sign-ins it proved serializes with them:
/// each sign-in either commits before the revocation or is fenced, and
/// neither side fails on storage (no lock-order deadlock).
pub async fn session_fence_serializes_with_a_revocation<H: GrantHarness>(h: &H) {
    use sid_core::models::{Credential, CredentialData, CredentialType};
    for round in 0..10 {
        let owner = h.owner().await;
        let record = format!("revoked-{round}");
        let password = stored_password(h, owner.clone(), record.as_bytes()).await;
        // A passkey keeps the account usable, so the password can be revoked.
        h.credentials()
            .create_credential(
                &Credential::new(
                    owner.clone(),
                    CredentialType::WebAuthn,
                    CredentialData::new(b"passkey".to_vec()),
                    None,
                ),
                ctx(),
            )
            .await
            .unwrap();
        let proved = fence(password.id, record.as_bytes());
        let sessions: Vec<_> = (0..4).map(|_| session(owner.clone())).collect();
        let creates = sessions
            .iter()
            .map(|s| h.store().create_session_atomic(s, 3, proof(&proved), ctx()));
        let revoke = h.credentials().revoke_credential(password.id, ctx());
        let (created, revoked) = tokio::join!(futures::future::join_all(creates), revoke);
        assert_eq!(
            revoked.unwrap(),
            sid_core::models::CredentialRevocation::Revoked,
            "round {round}"
        );
        for outcome in created {
            assert!(
                matches!(outcome, Ok(_) | Err(Error::Fenced(_))),
                "round {round}: {outcome:?}"
            );
        }
    }
}

/// Every store, whether or not it keeps its owners' principals, refuses a
/// session proved by an assignment it does not hold and stores nothing: an
/// assignment proof is checked or refused, never ignored.
pub async fn an_assignment_proof_is_never_ignored<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let session = session(owner);
    let unknown = sid_core::models::PrincipalAssignmentFence {
        principal: sid_core::models::PrincipalId::new(),
        profile: sid_core::models::ProfileId::generate(),
        revision: 1,
    };
    let created = h
        .store()
        .create_session_atomic(
            &session,
            0,
            Some(sid_core::models::SignInProof::Assignment(unknown)),
            ctx(),
        )
        .await;
    assert!(matches!(created, Err(Error::Fenced(_))), "{created:?}");
    assert!(!exists(h, session.id).await);
}

/// Every store, whether or not it keeps its owners' upstream links, refuses a
/// session proved by a link it does not hold and stores nothing: a link proof
/// is checked or refused, never ignored.
pub async fn an_upstream_link_proof_is_never_ignored<H: GrantHarness>(h: &H) {
    let session = session(h.owner().await);
    let unknown = sid_core::models::UpstreamLinkFence {
        link: sid_core::models::UpstreamIdentityId(Uuid::now_v7()),
        profile: sid_core::models::ProfileId::generate(),
        provider: sid_core::models::UpstreamProviderId::generate(),
        subject: "unknown".into(),
    };
    let created = h
        .store()
        .create_session_atomic(
            &session,
            0,
            Some(sid_core::models::SignInProof::UpstreamLink(&unknown)),
            ctx(),
        )
        .await;
    assert!(matches!(created, Err(Error::Fenced(_))), "{created:?}");
    assert!(!exists(h, session.id).await);
}

/// A session proved by a principal assignment commits only while that
/// principal is still assigned to the session's owner at the revision the
/// sign-in read: released (the association retired) or another owner's, it
/// admits nothing, with or without a session limit.
pub async fn a_session_commits_only_under_its_current_assignment<H: AssignmentHarness>(h: &H) {
    use sid_core::models::SignInProof;
    let owner = h.owner().await;
    let fence = h.assign(&owner).await;
    for limit in [0, 5] {
        let current = session(owner);
        h.store()
            .create_session_atomic(&current, limit, Some(SignInProof::Assignment(fence)), ctx())
            .await
            .expect("the current assignment admits its session");
        assert!(exists(h, current.id).await, "limit {limit}");
    }

    // Another owner's session is not admitted by this owner's assignment.
    let stranger = h.owner().await;
    let theirs = session(stranger);
    assert!(matches!(
        h.store()
            .create_session_atomic(&theirs, 0, Some(SignInProof::Assignment(fence)), ctx())
            .await,
        Err(Error::Fenced(_))
    ));
    assert!(!exists(h, theirs.id).await);

    h.release(&fence).await;
    for limit in [0, 5] {
        let late = session(owner);
        assert!(
            matches!(
                h.store()
                    .create_session_atomic(
                        &late,
                        limit,
                        Some(SignInProof::Assignment(fence)),
                        ctx()
                    )
                    .await,
                Err(Error::Fenced(_))
            ),
            "limit {limit}: a released assignment admits nothing"
        );
        assert!(!exists(h, late.id).await);
    }
}

/// A session proved by an answer by reference commits only while the kept
/// snapshot it was resolved against is unchanged: under the same snapshot it
/// is stored; once another revision replaced it before the commit, it is
/// refused and nothing is stored. A credential or bare assignment proof is
/// not held to the snapshot.
pub async fn a_reference_session_commits_only_while_its_snapshot_holds<H: AssignmentHarness>(
    h: &H,
) {
    use sid_core::models::SignInProof;
    use sid_core::models::admitted_disclosure::{AdmittedDisclosure, AdmittedValue};
    let owner = h.federated_owner().await;
    let fence = h.assign(&owner).await;
    let snapshot = |revision: u64, value: &str| AdmittedDisclosure {
        local_reference: owner,
        revision,
        complete: true,
        root: [u8::try_from(revision).unwrap(); 32],
        assurance: 0,
        values: vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "given_name".into(),
            value: Some(value.into()),
            verification: None,
            evidence: Default::default(),
        }],
        decisions: Vec::new(),
        source: None,
    };
    let first = snapshot(1, "Dmitry");
    h.keep(&first, None).await;
    let by_reference = SignInProof::Reference {
        assignment: fence,
        kept: &first,
    };
    let held = session(owner);
    h.store()
        .create_session_atomic(&held, 0, Some(by_reference), ctx())
        .await
        .expect("the snapshot it referred to admits its session");
    assert!(exists(h, held.id).await);

    // Replaced before this commit: refused, nothing stored, though the
    // assignment is unchanged.
    let second = snapshot(2, "Vasily");
    h.keep(&second, Some(&first)).await;
    for limit in [0, 5] {
        let late = session(owner);
        assert!(
            matches!(
                h.store()
                    .create_session_atomic(&late, limit, Some(by_reference), ctx())
                    .await,
                Err(Error::Fenced(_))
            ),
            "limit {limit}: a replaced snapshot admits nothing"
        );
        assert!(!exists(h, late.id).await);
    }
    // The bare assignment is not held to the snapshot.
    let plain = session(owner);
    h.store()
        .create_session_atomic(&plain, 0, Some(SignInProof::Assignment(fence)), ctx())
        .await
        .expect("an inline answer is not held to the earlier snapshot");
}

fn under_policy(epoch: i64) -> MutationContext {
    ctx().fenced_by(sid_core::models::ActorFence::LoginPolicy { epoch })
}

/// Every store, whether or not it keeps the login-policy epoch, refuses a
/// session or code fenced by an epoch that does not hold and stores nothing:
/// a fence is checked or refused, never ignored. No policy write produces a
/// negative epoch.
pub async fn a_login_policy_fence_is_never_ignored<H: GrantHarness>(h: &H) {
    fn refused<T>(outcome: &sid_core::Result<T>) -> bool {
        matches!(outcome, Err(Error::Fenced(_) | Error::Validation(_)))
    }
    let owner = h.owner().await;
    let resource = h.resource().await;

    let session = session(owner.clone());
    let created = h
        .store()
        .create_session_atomic(&session, 0, None, under_policy(-1))
        .await;
    assert!(refused(&created), "{created:?}");
    assert!(h.store().get_session(session.id).await.unwrap().is_none());

    let code = code(h, owner, resource).await;
    let created = h.store().create_auth_code(&code, under_policy(-1)).await;
    assert!(refused(&created), "{created:?}");
    assert!(
        h.store()
            .get_auth_code_by_hash(&code.code_hash)
            .await
            .unwrap()
            .is_none()
    );
}

/// A session decided under a login policy commits only while that policy is
/// current: under the current epoch it commits, with or without a session
/// limit; once a policy write advanced the epoch, the earlier one admits
/// nothing. Before any policy write no epoch holds.
pub async fn session_commits_only_under_the_current_login_policy<H: LoginPolicyHarness>(h: &H) {
    let owner = h.owner().await;
    let unwritten = session(owner.clone());
    assert!(matches!(
        h.store()
            .create_session_atomic(&unwritten, 0, None, under_policy(1))
            .await,
        Err(Error::Fenced(_))
    ));
    assert!(!exists(h, unwritten.id).await);

    let first = h.advance_login_policy().await;
    for limit in [0, 5] {
        let current = session(owner.clone());
        h.store()
            .create_session_atomic(&current, limit, None, under_policy(first))
            .await
            .unwrap();
        assert!(exists(h, current.id).await, "limit {limit}");
    }

    let second = h.advance_login_policy().await;
    assert!(second > first);
    for limit in [0, 5] {
        let stale = session(owner.clone());
        let refused = h
            .store()
            .create_session_atomic(&stale, limit, None, under_policy(first))
            .await;
        assert!(
            matches!(refused, Err(Error::Fenced(_))),
            "limit {limit}: {refused:?}"
        );
        assert!(!exists(h, stale.id).await, "limit {limit}");
    }
}

/// An authorization code decided under a login policy commits only while it
/// is current: a policy write between the decision and the commit refuses
/// the code and stores nothing.
pub async fn auth_code_commits_only_under_the_current_login_policy<H: LoginPolicyHarness>(h: &H) {
    let owner = h.owner().await;
    let resource = h.resource().await;
    let epoch = h.advance_login_policy().await;
    let current = code(h, owner.clone(), resource).await;
    h.store()
        .create_auth_code(&current, under_policy(epoch))
        .await
        .unwrap();
    assert!(
        h.store()
            .get_auth_code_by_hash(&current.code_hash)
            .await
            .unwrap()
            .is_some()
    );

    h.advance_login_policy().await;
    let stale = code(h, owner, resource).await;
    assert!(matches!(
        h.store()
            .create_auth_code(&stale, under_policy(epoch))
            .await,
        Err(Error::Fenced(_))
    ));
    assert!(
        h.store()
            .get_auth_code_by_hash(&stale.code_hash)
            .await
            .unwrap()
            .is_none()
    );
}

/// A policy write racing sessions decided under the policy before it
/// serializes with them: each either commits before the write or is fenced,
/// and none commits under the earlier policy after the write.
pub async fn a_policy_write_serializes_with_its_sessions<H: LoginPolicyHarness>(h: &H) {
    let owner = h.owner().await;
    let epoch = h.advance_login_policy().await;
    let sessions: Vec<_> = (0..6).map(|_| session(owner.clone())).collect();
    let creates = sessions.iter().map(|s| {
        h.store()
            .create_session_atomic(s, 10, None, under_policy(epoch))
    });
    let (created, advanced) =
        tokio::join!(futures::future::join_all(creates), h.advance_login_policy());
    assert!(advanced > epoch);
    for (s, outcome) in sessions.iter().zip(created) {
        match outcome {
            Ok(_) => assert!(exists(h, s.id).await),
            Err(Error::Fenced(_)) => assert!(!exists(h, s.id).await),
            Err(e) => panic!("{e:?}"),
        }
    }
    let late = session(owner);
    assert!(matches!(
        h.store()
            .create_session_atomic(&late, 3, None, under_policy(epoch))
            .await,
        Err(Error::Fenced(_))
    ));
}

/// Creating a session never replaces one: an existing id is `Conflict` with or
/// without a session limit, and the stored session keeps its authentication.
pub async fn session_create_never_replaces<H: GrantHarness>(h: &H) {
    let first = session(h.owner().await);
    h.store()
        .create_session_atomic(&first, 0, None, ctx())
        .await
        .unwrap();
    let mut again = first.clone();
    again.amr = vec!["pwd".into(), "otp".into()];
    again.assurance_level = AuthLevel::Standard;

    for limit in [0, 5] {
        let err = h
            .store()
            .create_session_atomic(&again, limit, None, ctx())
            .await
            .expect_err("a create over an existing session");
        assert!(matches!(err, Error::Conflict(_)), "limit {limit}: {err:?}");
    }
    let stored = h.store().get_session(first.id).await.unwrap().unwrap();
    assert_eq!(stored.profile_id, first.profile_id);
    assert_eq!(stored.authentication(), first.authentication());
}

/// Ending a session removes it; ending it again ends nothing.
pub async fn session_end<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    h.store()
        .create_session_atomic(&s, 0, None, ctx())
        .await
        .unwrap();

    let ended = h.store().delete_session(s.id, &end(), ctx()).await.unwrap();

    assert_eq!(ended, vec![s.id]);
    assert!(!exists(h, s.id).await);
    assert!(
        h.store()
            .delete_session(s.id, &end(), ctx())
            .await
            .unwrap()
            .is_empty(),
        "a session already gone ends nothing"
    );
}

/// An owner's listing holds exactly its stored sessions, newest first, with
/// the expired ones (what is current is the caller's to decide); another
/// owner's sessions and an ended one are not in it.
pub async fn sessions_listed_per_owner<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let other = h.owner().await;
    let mut oldest = session(owner.clone());
    oldest.created_at = ms(Timestamp::now() - Duration::from_hours(3));
    oldest.expires_at = ms(Timestamp::now() - Duration::from_hours(1));
    let mut ended = session(owner.clone());
    ended.created_at = ms(Timestamp::now() - Duration::from_hours(2));
    let mut middle = session(owner.clone());
    middle.created_at = ms(Timestamp::now() - Duration::from_hours(1));
    let newest = session(owner.clone());
    let foreign = session(other.clone());
    for s in [&oldest, &ended, &middle, &newest, &foreign] {
        h.store()
            .create_session_atomic(s, 0, None, ctx())
            .await
            .unwrap();
    }
    h.store()
        .delete_session(ended.id, &end(), ctx())
        .await
        .unwrap();

    let listed: Vec<SessionId> = h
        .store()
        .list_sessions(&owner)
        .await
        .unwrap()
        .iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(listed, vec![newest.id, middle.id, oldest.id]);
    let theirs = h.store().list_sessions(&other).await.unwrap();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].id, foreign.id);
    assert_eq!(theirs[0].profile_id, other);
}

/// A session redeemed from a grant ends with the session it reuses: ending
/// the redeemed one leaves the other, ending that one (directly or by the
/// session limit) ends what it authenticated and nothing else.
pub async fn session_end_ends_what_it_authenticated<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let dependent_of = |sso: &Session<H::Owner>| {
        session(owner.clone()).with_grant_authentication(&sso.grant_authentication())
    };
    let sso = session(owner.clone());
    let unrelated = session(owner.clone());
    let app = dependent_of(&sso);
    for s in [&sso, &unrelated, &app] {
        h.store()
            .create_session_atomic(s, 0, None, ctx())
            .await
            .unwrap();
    }
    assert_eq!(
        h.store()
            .get_session(app.id)
            .await
            .unwrap()
            .unwrap()
            .authenticated_by,
        Some(sso.id)
    );

    // An application's sign-out does not end the session it reused.
    h.store()
        .delete_session(app.id, &end(), ctx())
        .await
        .unwrap();
    assert!(!exists(h, app.id).await);
    assert!(exists(h, sso.id).await);

    let app = dependent_of(&sso);
    h.store()
        .create_session_atomic(&app, 0, None, ctx())
        .await
        .unwrap();
    let mut ended = h
        .store()
        .delete_session(sso.id, &end(), ctx())
        .await
        .unwrap();
    ended.sort_by_key(SessionId::to_string);
    let mut expected = vec![sso.id, app.id];
    expected.sort_by_key(SessionId::to_string);
    assert_eq!(ended, expected);
    assert!(exists(h, unrelated.id).await);

    // The limit evicting a session evicts what it authenticated too.
    let owner = h.owner().await;
    let mut sso = session(owner.clone());
    sso.created_at = Timestamp::now() - Duration::from_mins(1);
    h.store()
        .create_session_atomic(&sso, 0, None, ctx())
        .await
        .unwrap();
    let mut app = session(owner.clone()).with_grant_authentication(&sso.grant_authentication());
    app.created_at = Timestamp::now() - Duration::from_secs(30);
    h.store()
        .create_session_atomic(&app, 0, None, ctx())
        .await
        .unwrap();
    let newest = session(owner);
    let evicted = h
        .store()
        .create_session_atomic(&newest, 2, None, ctx())
        .await
        .unwrap();
    assert!(
        evicted.contains(&sso.id) && evicted.contains(&app.id),
        "{evicted:?}"
    );
    assert!(!exists(h, app.id).await);
    assert!(exists(h, newest.id).await);
}

/// Ending a session takes its refresh tokens and those of the sessions it
/// authenticated in the same transition: no refresh outlives its session.
pub async fn session_end_takes_refresh_tokens<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let resource = h.resource().await;
    let parent = session(owner.clone());
    let dependent = session(owner).with_grant_authentication(&parent.grant_authentication());
    let mut tokens = Vec::new();
    for s in [&parent, &dependent] {
        let token = refresh(s, Uuid::now_v7(), resource);
        redeemed(h, s, &token).await;
        tokens.push(token);
    }

    let ended = h
        .store()
        .delete_session(parent.id, &end(), ctx())
        .await
        .unwrap();

    assert_eq!(ended.len(), 2);
    for token in &tokens {
        assert!(
            stored_refresh(h, token).await.is_none(),
            "a refresh token outlived its session"
        );
    }
}

/// Creating a session at the owner's limit evicts the oldest; a limit of 0 is
/// unlimited, under the limit nothing is evicted, and concurrent sign-ins
/// never leave more sessions than the limit.
pub async fn session_limit_evicts_oldest<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let mut oldest = session(owner.clone());
    oldest.created_at = Timestamp::now() - Duration::from_mins(2);
    let mut middle = session(owner.clone());
    middle.created_at = Timestamp::now() - Duration::from_mins(1);
    for s in [&oldest, &middle] {
        let evicted = h
            .store()
            .create_session_atomic(s, 0, None, ctx())
            .await
            .unwrap();
        assert!(evicted.is_empty(), "a limit of 0 evicted a session");
    }

    let newest = session(owner);
    let evicted = h
        .store()
        .create_session_atomic(&newest, 2, None, ctx())
        .await
        .unwrap();
    assert_eq!(
        evicted,
        vec![oldest.id],
        "the oldest session was not evicted"
    );
    assert!(!exists(h, oldest.id).await);
    for kept in [&middle, &newest] {
        assert!(exists(h, kept.id).await);
    }

    let under = session(h.owner().await);
    assert!(
        h.store()
            .create_session_atomic(&under, 5, None, ctx())
            .await
            .unwrap()
            .is_empty()
    );

    let racing = h.owner().await;
    let s: Vec<_> = (0..6).map(|_| session(racing.clone())).collect();
    let create = |i: usize| h.store().create_session_atomic(&s[i], 2, None, ctx());
    let (a, b, c, d, e, f) = tokio::join!(
        create(0),
        create(1),
        create(2),
        create(3),
        create(4),
        create(5)
    );
    for result in [a, b, c, d, e, f] {
        result.unwrap();
    }
    let mut left = 0;
    for one in &s {
        left += usize::from(exists(h, one.id).await);
    }
    assert_eq!(left, 2, "concurrent sign-ins exceeded the session limit");
}

/// A session a browser signed in with is found by its secret's hash and only
/// by it, with the CSRF token it was stored with; one hash belongs to one
/// session.
pub async fn session_found_by_browser_secret<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let secret = browser_secret();
    let csrf = BrowserCsrfToken::from_bytes(*browser_secret().as_bytes());
    let mut signed_in = session(owner.clone());
    signed_in.browser_secret_hash = Some(secret);
    signed_in.browser_csrf = Some(csrf);
    h.store()
        .create_session_atomic(&signed_in, 0, None, ctx())
        .await
        .unwrap();
    let native = session(owner.clone());
    h.store()
        .create_session_atomic(&native, 0, None, ctx())
        .await
        .unwrap();

    let found = h
        .store()
        .get_session_by_browser_secret(&secret)
        .await
        .unwrap()
        .expect("the signed-in session");
    assert_eq!(found.id, signed_in.id);
    assert_eq!(found.browser_secret_hash, Some(secret));
    assert_eq!(found.browser_csrf, Some(csrf));
    assert_eq!(
        h.store()
            .get_session(signed_in.id)
            .await
            .unwrap()
            .unwrap()
            .browser_csrf,
        Some(csrf)
    );
    assert!(
        h.store()
            .get_session_by_browser_secret(&browser_secret())
            .await
            .unwrap()
            .is_none()
    );
    let stored_native = h.store().get_session(native.id).await.unwrap().unwrap();
    assert_eq!(stored_native.browser_secret_hash, None);
    assert_eq!(stored_native.browser_csrf, None);

    let mut second = session(owner);
    second.browser_secret_hash = Some(secret);
    assert!(
        h.store()
            .create_session_atomic(&second, 0, None, ctx())
            .await
            .is_err(),
        "a second session with one browser secret"
    );
    assert!(!exists(h, second.id).await);
}

/// Last activity only moves forward: an earlier time does not lower it,
/// concurrent touches keep the latest, and touching an unknown session
/// creates nothing.
pub async fn touch_session_keeps_latest_activity<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    h.store()
        .create_session_atomic(&s, 0, None, ctx())
        .await
        .unwrap();
    let last_activity = || async {
        h.store()
            .get_session(s.id)
            .await
            .unwrap()
            .unwrap()
            .last_activity_at
    };

    let now = ms(Timestamp::now());
    h.store().touch_session(s.id, now).await.unwrap();
    h.store()
        .touch_session(s.id, now - Duration::from_mins(5))
        .await
        .unwrap();
    assert_eq!(last_activity().await, Some(now));

    let at = |seconds| now + Duration::from_secs(seconds);
    let (a, b, c, d) = tokio::join!(
        h.store().touch_session(s.id, at(3)),
        h.store().touch_session(s.id, at(1)),
        h.store().touch_session(s.id, at(4)),
        h.store().touch_session(s.id, at(2)),
    );
    for result in [a, b, c, d] {
        result.unwrap();
    }
    assert_eq!(last_activity().await, Some(at(4)));

    let unknown = SessionId::generate();
    h.store().touch_session(unknown, now).await.unwrap();
    assert!(!exists(h, unknown).await);
}

/// A stored code reads back with everything its redemption needs, the
/// authorizing session's step-up included; an unknown hash finds nothing.
pub async fn auth_code_roundtrip<H: GrantHarness>(h: &H) {
    let code = code(h, h.owner().await, h.resource().await).await;
    h.store().create_auth_code(&code, ctx()).await.unwrap();

    let stored = h
        .store()
        .get_auth_code_by_hash(&code.code_hash)
        .await
        .unwrap()
        .expect("stored code");
    assert!(!stored.used);
    assert_eq!(stored.profile_id, code.profile_id);
    assert_eq!(stored.client_id, code.client_id);
    assert_eq!(stored.redirect_uri, code.redirect_uri);
    assert_eq!(stored.scopes, code.scopes);
    assert_eq!(stored.code_challenge, code.code_challenge);
    assert_eq!(stored.nonce, code.nonce);
    assert_eq!(stored.resource, code.resource);
    assert_eq!(stored.authentication, code.authentication);
    // The proof and the issuing site received with it, byte for byte.
    assert_eq!(stored.presentation, code.presentation);
    assert_eq!(stored.issuer_site, code.issuer_site);
    assert_eq!(stored.invitation_confirmation, code.invitation_confirmation);
    assert_eq!(stored.own_use, code.own_use);
    assert!(
        h.store()
            .get_auth_code_by_hash(Uuid::now_v7().as_bytes())
            .await
            .unwrap()
            .is_none()
    );

    // The session it is redeemed for keeps what it covered; one without a
    // record reads back without one.
    let mut own = session(code.profile_id.clone());
    own.client_id = Some(code.client_id.clone());
    own.own_use = code.own_use;
    let token = refresh(&own, Uuid::now_v7(), code.resource);
    assert_eq!(
        h.store()
            .redeem_auth_code(&code.code_hash, &own, &token, ctx())
            .await
            .unwrap(),
        AuthCodeRedemption::Redeemed
    );
    let plain = session(code.profile_id.clone());
    h.store()
        .create_session_atomic(&plain, 0, None, ctx())
        .await
        .unwrap();
    for expected in [&own, &plain] {
        let read = h.store().get_session(expected.id).await.unwrap().unwrap();
        assert_eq!(read.own_use, expected.own_use);
    }
}

/// A code is stored only while its authorizing session exists: one issued
/// after that session ended (a logout racing the authorization) is refused
/// as `NotFound` and stores nothing, so it can never mint a session later.
pub async fn auth_code_needs_its_authorizing_session<H: GrantHarness>(h: &H) {
    let code = code(h, h.owner().await, h.resource().await).await;
    h.store()
        .delete_session(code.authentication.session, &end(), ctx())
        .await
        .unwrap();

    let err = h
        .store()
        .create_auth_code(&code, ctx())
        .await
        .expect_err("a code of an ended session");
    assert!(matches!(err, Error::NotFound(_)), "{err:?}");
    assert!(
        h.store()
            .get_auth_code_by_hash(&code.code_hash)
            .await
            .unwrap()
            .is_none(),
        "a refused code was stored"
    );
}

/// A code is redeemed once: the redemption stores its session and refresh
/// token and marks the code; a second one stores nothing and names the first
/// session so its tokens can be revoked (RFC 6749 §4.1.2). Issuing the code
/// again never makes it usable.
pub async fn auth_code_redeem_once<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let resource = h.resource().await;
    let code = code(h, owner.clone(), resource).await;
    h.store().create_auth_code(&code, ctx()).await.unwrap();
    let first = session(owner.clone());
    let first_token = refresh(&first, Uuid::now_v7(), resource);

    assert_eq!(
        h.store()
            .redeem_auth_code(&code.code_hash, &first, &first_token, ctx())
            .await
            .unwrap(),
        AuthCodeRedemption::Redeemed
    );
    let used = h
        .store()
        .get_auth_code_by_hash(&code.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(used.used);
    assert_eq!(used.session_id, Some(first.id));
    assert!(exists(h, first.id).await);
    assert!(stored_refresh(h, &first_token).await.is_some());

    let again = session(owner);
    let again_token = refresh(&again, Uuid::now_v7(), resource);
    assert_eq!(
        h.store()
            .redeem_auth_code(&code.code_hash, &again, &again_token, ctx())
            .await
            .unwrap(),
        AuthCodeRedemption::AlreadyRedeemed {
            session_id: Some(first.id)
        }
    );
    assert!(
        !exists(h, again.id).await,
        "a refused redemption stored a session"
    );
    assert!(
        stored_refresh(h, &again_token).await.is_none(),
        "a refused redemption stored a refresh token"
    );

    let err = h
        .store()
        .create_auth_code(&code, ctx())
        .await
        .expect_err("issuing an existing code");
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(
        h.store()
            .get_auth_code_by_hash(&code.code_hash)
            .await
            .unwrap()
            .unwrap()
            .used,
        "a redeemed code was made usable again"
    );
}

/// Concurrent redemptions of one code: exactly one gets its session stored.
pub async fn auth_code_concurrent_redeem<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let resource = h.resource().await;
    let code = code(h, owner.clone(), resource).await;
    h.store().create_auth_code(&code, ctx()).await.unwrap();
    let sessions: Vec<_> = (0..4).map(|_| session(owner.clone())).collect();
    let tokens: Vec<_> = sessions
        .iter()
        .map(|s| refresh(s, Uuid::now_v7(), resource))
        .collect();
    let redeem = |i: usize| {
        h.store()
            .redeem_auth_code(&code.code_hash, &sessions[i], &tokens[i], ctx())
    };

    let (a, b, c, d) = tokio::join!(redeem(0), redeem(1), redeem(2), redeem(3));

    let results: Vec<_> = [a, b, c, d].into_iter().map(Result::unwrap).collect();
    let winners: Vec<_> = (0..4)
        .filter(|&i| results[i] == AuthCodeRedemption::Redeemed)
        .collect();
    assert_eq!(winners.len(), 1, "exactly one redemption: {results:?}");
    for (i, s) in sessions.iter().enumerate() {
        assert_eq!(exists(h, s.id).await, i == winners[0]);
    }
}

/// A redeemed refresh token reads back with its owner, family, resource and
/// key binding.
pub async fn refresh_token_roundtrip<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    let mut token = refresh(&s, Uuid::now_v7(), h.resource().await);
    token.scopes = vec!["openid".into(), "profile".into()];
    token.dpop_jkt = Some("IzldvVrK202QRbmgX2y6_CaeNdfk9cCd6-2B-mLPdBA".into());
    redeemed(h, &s, &token).await;

    let stored = stored_refresh(h, &token).await.expect("stored token");
    assert_eq!(stored.id, token.id);
    assert_eq!(stored.session_id, s.id);
    assert_eq!(stored.profile_id, s.profile_id);
    assert_eq!(stored.client_id, token.client_id);
    assert_eq!(stored.scopes, token.scopes);
    assert_eq!(stored.resource, token.resource);
    assert_eq!(stored.family_id, token.family_id);
    assert_eq!(stored.dpop_jkt, token.dpop_jkt);
    assert!(!stored.revoked);
    assert!(
        h.store()
            .get_refresh_token_by_hash(Uuid::now_v7().as_bytes())
            .await
            .unwrap()
            .is_none()
    );
}

/// Rotation replaces the presented token in one write: it keeps a grace
/// window for a client retry (a retry inside it rotates again and keeps the
/// window); revoking the family ends every token and window, after which
/// nothing rotates.
pub async fn rotate_refresh_token<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    let resource = h.resource().await;
    let family = Uuid::now_v7();
    let old = refresh(&s, family, resource);
    redeemed(h, &s, &old).await;
    let grace = Timestamp::now() + Duration::from_secs(30);

    let first = refresh(&s, family, resource);
    assert!(
        h.store()
            .rotate_refresh_token(old.id, &first, grace, ctx())
            .await
            .unwrap()
    );
    let replaced = stored_refresh(h, &old).await.unwrap();
    assert!(replaced.revoked);
    assert_eq!(replaced.replaced_by, Some(first.id));
    let window = replaced.grace_expires_at.expect("grace window");
    assert!(!stored_refresh(h, &first).await.unwrap().revoked);

    let retry = refresh(&s, family, resource);
    assert!(
        h.store()
            .rotate_refresh_token(
                old.id,
                &retry,
                Timestamp::now() + Duration::from_secs(300),
                ctx()
            )
            .await
            .unwrap()
    );
    assert_eq!(
        stored_refresh(h, &old)
            .await
            .unwrap()
            .grace_expires_at
            .map(|t| t.as_millisecond()),
        Some(window.as_millisecond()),
        "a retry moved the grace window"
    );

    assert_eq!(
        h.store()
            .revoke_refresh_tokens_by_family(family, ctx())
            .await
            .unwrap(),
        3
    );
    for token in [&old, &first, &retry] {
        let stored = stored_refresh(h, token).await.unwrap();
        assert!(stored.revoked);
        assert!(stored.grace_expires_at.is_none(), "a grace window survived");
    }
    let late = refresh(&s, family, resource);
    assert!(
        !h.store()
            .rotate_refresh_token(old.id, &late, grace, ctx())
            .await
            .unwrap()
    );
    assert!(
        stored_refresh(h, &late).await.is_none(),
        "rotated after revocation"
    );
}

/// Signing out revokes every refresh token of the session, grace windows
/// included: a rotated token cannot be retried afterwards.
pub async fn rotate_after_sign_out_is_refused<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    let resource = h.resource().await;
    let family = Uuid::now_v7();
    let old = refresh(&s, family, resource);
    redeemed(h, &s, &old).await;
    let next = refresh(&s, family, resource);
    h.store()
        .rotate_refresh_token(
            old.id,
            &next,
            Timestamp::now() + Duration::from_secs(30),
            ctx(),
        )
        .await
        .unwrap();

    assert_eq!(
        h.store()
            .revoke_refresh_tokens_by_session(s.id, ctx())
            .await
            .unwrap(),
        2
    );

    let retry = refresh(&s, family, resource);
    assert!(
        !h.store()
            .rotate_refresh_token(
                old.id,
                &retry,
                Timestamp::now() + Duration::from_secs(30),
                ctx()
            )
            .await
            .unwrap(),
        "a grace window outlived sign-out"
    );
    assert!(stored_refresh(h, &retry).await.is_none());
}

/// Concurrent rotations of one token inside no grace window: the first
/// replaces it, and the others all rotate within the grace window it opened
/// or are refused; the family never forks outside the presented token.
pub async fn concurrent_rotation<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    let resource = h.resource().await;
    let family = Uuid::now_v7();
    let old = refresh(&s, family, resource);
    redeemed(h, &s, &old).await;
    let next: Vec<_> = (0..4).map(|_| refresh(&s, family, resource)).collect();
    let grace = Timestamp::now() + Duration::from_secs(30);
    let rotate = |i: usize| {
        h.store()
            .rotate_refresh_token(old.id, &next[i], grace, ctx())
    };

    let (a, b, c, d) = tokio::join!(rotate(0), rotate(1), rotate(2), rotate(3));

    let rotated: Vec<bool> = [a, b, c, d].into_iter().map(Result::unwrap).collect();
    assert!(rotated.contains(&true), "no concurrent rotation succeeded");
    let replaced = stored_refresh(h, &old).await.unwrap();
    assert!(replaced.revoked);
    for (i, token) in next.iter().enumerate() {
        assert_eq!(
            stored_refresh(h, token).await.is_some(),
            rotated[i],
            "a rotation's result does not match what it stored"
        );
    }
}

/// A sign-in's pending second-factor context of `owner`, as its first factor
/// stores it.
fn pending_context<O>(owner: O) -> Session<O> {
    let mut pending = session(owner);
    pending.is_provisional = true;
    pending.scopes = vec![sid_core::models::session::SECOND_FACTOR_SCOPE.to_string()];
    pending
}

/// Pending sign-ins take no session slot: under a limit of two, one full
/// session and two pending contexts, completing one keeps the full session
/// and the other pending one. Counting them evicted a full session for a
/// sign-in that had not finished.
pub async fn a_pending_context_takes_no_session_slot<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let full = session(owner.clone());
    h.store()
        .create_session_atomic(&full, 2, None, ctx())
        .await
        .unwrap();
    let first = pending_context(owner.clone());
    let second = pending_context(owner.clone());
    for pending in [&first, &second] {
        h.store()
            .create_session_atomic(pending, 2, None, ctx())
            .await
            .unwrap();
    }
    assert!(h.store().get_session(full.id).await.unwrap().is_some());

    let completed = session(owner);
    let evicted = h
        .store()
        .complete_pending_session(first.id, &end(), &completed, 2, None, None, ctx())
        .await
        .unwrap();

    assert!(evicted.is_empty(), "{evicted:?}");
    assert!(h.store().get_session(full.id).await.unwrap().is_some());
    assert!(h.store().get_session(second.id).await.unwrap().is_some());
    assert!(h.store().get_session(completed.id).await.unwrap().is_some());
    assert!(h.store().get_session(first.id).await.unwrap().is_none());
}

/// Storing a pending context evicts nothing: under a limit of one with one
/// full session, the sign-in that has not finished leaves that session.
/// Checking the limit for it ended a live session for a sign-in that may
/// never finish.
pub async fn a_pending_context_evicts_no_session<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let full = session(owner.clone());
    h.store()
        .create_session_atomic(&full, 1, None, ctx())
        .await
        .unwrap();
    let pending = pending_context(owner);
    let evicted = h
        .store()
        .create_session_atomic(&pending, 1, None, ctx())
        .await
        .unwrap();

    assert!(evicted.is_empty(), "{evicted:?}");
    assert!(h.store().get_session(full.id).await.unwrap().is_some());
    assert!(h.store().get_session(pending.id).await.unwrap().is_some());
}

/// A pending context completes once: concurrent completions store one
/// session, and one ended before (completed, or ended with its owner's
/// sessions) completes nothing.
pub async fn a_pending_context_completes_once<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let pending = pending_context(owner.clone());
    h.store()
        .create_session_atomic(&pending, 0, None, ctx())
        .await
        .unwrap();
    let (a, b) = (session(owner.clone()), session(owner.clone()));
    let completion = end();
    let (first, second) = tokio::join!(
        h.store()
            .complete_pending_session(pending.id, &completion, &a, 0, None, None, ctx()),
        h.store()
            .complete_pending_session(pending.id, &completion, &b, 0, None, None, ctx()),
    );
    let stored = [
        h.store().get_session(a.id).await.unwrap().is_some(),
        h.store().get_session(b.id).await.unwrap().is_some(),
    ];
    assert_eq!(stored.iter().filter(|s| **s).count(), 1, "{stored:?}");
    let refused = if stored[0] { second } else { first };
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");

    let ended = pending_context(owner.clone());
    h.store()
        .create_session_atomic(&ended, 0, None, ctx())
        .await
        .unwrap();
    h.store()
        .delete_session(ended.id, &end(), ctx())
        .await
        .unwrap();
    let late = session(owner);
    let refused = h
        .store()
        .complete_pending_session(ended.id, &end(), &late, 0, None, None, ctx())
        .await;
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
    assert!(h.store().get_session(late.id).await.unwrap().is_none());
}

/// A pending context whose time ran out before its completion commits
/// completes nothing, whatever an earlier read saw: the commit itself checks
/// it. Checking only on the read let a context that expired between the read
/// and the write become a session.
pub async fn an_expired_pending_context_completes_nothing<H: GrantHarness>(h: &H) {
    let owner = h.owner().await;
    let mut pending = pending_context(owner.clone());
    pending.expires_at = ms(Timestamp::now() - jiff::SignedDuration::from_secs(1));
    h.store()
        .create_session_atomic(&pending, 0, None, ctx())
        .await
        .unwrap();
    let late = session(owner);
    let refused = h
        .store()
        .complete_pending_session(pending.id, &end(), &late, 0, None, None, ctx())
        .await;
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
    assert!(h.store().get_session(late.id).await.unwrap().is_none());
}

/// A pending completion that registers a passkey paid for by a single-use
/// code stores the passkey, spends the code and stores the session in one
/// commit. A second context paying with the same code (spent meanwhile), or
/// one that ended, stores none of the three. Bug prevented: a passkey bound
/// before the spend that should pay for it, left active when that spend lost
/// to another sign-in or the set changed.
pub async fn a_pending_completion_binds_its_passkey_only_with_its_session<H: GrantHarness>(h: &H) {
    use sid_core::models::{Credential, CredentialData, CredentialSpend, CredentialType};
    let owner = h.owner().await;
    let codes = stored_password(h, owner.clone(), b"codes:AAAA,BBBB").await;
    let spend = CredentialSpend {
        credential: codes.id,
        read: b"codes:AAAA,BBBB".to_vec(),
        left: b"codes:BBBB".to_vec(),
    };
    let passkey = |name: &str| {
        Credential::new(
            owner.clone(),
            CredentialType::WebAuthn,
            CredentialData::new(name.as_bytes().to_vec()),
            Some(name.to_owned()),
        )
    };
    let has = |id| holds_active(h, owner.clone(), id);
    let first = pending_context(owner.clone());
    let second = pending_context(owner.clone());
    for pending in [&first, &second] {
        h.store()
            .create_session_atomic(pending, 0, None, ctx())
            .await
            .unwrap();
    }

    let (won, signed) = (passkey("won"), session(owner.clone()));
    h.store()
        .complete_pending_session(
            first.id,
            &end(),
            &signed,
            0,
            None,
            Some(&won),
            ctx().spending(spend.clone()),
        )
        .await
        .expect("the passkey, the spend and the session commit together");
    assert!(h.store().get_session(signed.id).await.unwrap().is_some());
    assert!(has(won.id).await);

    let (lost, late) = (passkey("lost"), session(owner.clone()));
    let refused = h
        .store()
        .complete_pending_session(
            second.id,
            &end(),
            &late,
            0,
            None,
            Some(&lost),
            ctx().spending(spend),
        )
        .await;
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
    assert!(h.store().get_session(late.id).await.unwrap().is_none());
    assert!(!has(lost.id).await, "the losing context binds no passkey");

    let (orphan, after) = (passkey("orphan"), session(owner.clone()));
    let refused = h
        .store()
        .complete_pending_session(first.id, &end(), &after, 0, None, Some(&orphan), ctx())
        .await;
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
    assert!(!has(orphan.id).await, "an ended context binds no passkey");
}

/// Whether `owner` holds the active credential `id`.
async fn holds_active<H: GrantHarness>(
    h: &H,
    owner: H::Owner,
    id: sid_core::models::CredentialId,
) -> bool {
    h.credentials()
        .get_credentials_by_profile(owner, None)
        .await
        .unwrap()
        .iter()
        .any(|c| c.id == id && c.status.is_active())
}

/// A native generation of `credentials` refresh credentials for `session`,
/// bound to the key `jkt`.
fn native_generation<O>(session: &Session<O>, jkt: &str, credentials: usize) -> NativeGeneration {
    NativeGeneration {
        id: Uuid::now_v7(),
        session_id: session.id,
        key_jkt: jkt.to_owned(),
        credential_hashes: (0..credentials)
            .map(|_| {
                let mut hash = Uuid::new_v4().as_bytes().to_vec();
                hash.extend_from_slice(Uuid::new_v4().as_bytes());
                hash
            })
            .collect(),
        expires_at: ms(Timestamp::now() + days(30)),
        created_at: ms(Timestamp::now()),
    }
}

fn exchange() -> NativeExchange {
    NativeExchange::from_bytes(Uuid::new_v4().as_bytes()).expect("16 bytes")
}

/// A stored session of a new owner with its first native generation,
/// committed together.
async fn native_session<H: GrantHarness>(h: &H) -> (Session<H::Owner>, NativeGeneration) {
    let s = session(h.owner().await);
    let first = native_generation(&s, "jkt-conformance", 2);
    h.store()
        .create_session_atomic(&s, 0, None, ctx().issuing(first.clone()))
        .await
        .unwrap();
    (s, first)
}

async fn presented<H: GrantHarness>(h: &H, hash: &[u8]) -> Option<NativePresented> {
    h.store()
        .native_generation_by_credential(hash)
        .await
        .unwrap()
}

/// Each credential of a first generation names it, current, with its key
/// and expiry; a commit carrying a generation already stored is a conflict
/// and stores neither its session nor anything of the generation.
pub async fn native_generation_names_its_credentials<H: GrantHarness>(h: &H) {
    let (s, first) = native_session(h).await;
    for hash in &first.credential_hashes {
        let found = presented(h, hash).await.expect("credential stored");
        assert_eq!(found.generation, first.id);
        assert_eq!(found.session_id, s.id);
        assert_eq!(found.key_jkt, "jkt-conformance");
        assert_eq!(found.expires_at, first.expires_at);
        assert_eq!(found.state, NativeGenerationState::Current);
    }
    let other = session(h.owner().await);
    let again = h
        .store()
        .create_session_atomic(&other, 0, None, ctx().issuing(first.clone()))
        .await;
    assert!(matches!(again, Err(Error::Conflict(_))), "{again:?}");
    assert!(h.store().get_session(other.id).await.unwrap().is_none());
}

/// A session committed with its first generation stores both: the
/// generation is current for its key from the commit. A completion refused
/// (its pending context ended) stores neither the session nor the
/// generation.
pub async fn native_generation_commits_with_its_session<H: GrantHarness>(h: &H) {
    let s = session(h.owner().await);
    let first = native_generation(&s, "jkt-with-session", 2);
    h.store()
        .create_session_atomic(&s, 0, None, ctx().issuing(first.clone()))
        .await
        .unwrap();
    let found = presented(h, &first.credential_hashes[0])
        .await
        .expect("the generation committed with its session");
    assert_eq!(found.session_id, s.id);
    assert_eq!(found.key_jkt, "jkt-with-session");
    assert_eq!(found.state, NativeGenerationState::Current);

    let owner = h.owner().await;
    let late = session(owner);
    let orphan = native_generation(&late, "jkt-with-session", 2);
    let refused = h
        .store()
        .complete_pending_session(
            sid_core::models::SessionId::generate(),
            &end(),
            &late,
            0,
            None,
            None,
            ctx().issuing(orphan.clone()),
        )
        .await;
    assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
    assert!(h.store().get_session(late.id).await.unwrap().is_none());
    assert!(presented(h, &orphan.credential_hashes[0]).await.is_none());
}

/// A generation rotates once. A retry of the same exchange inside the window
/// answers the sealed result and stores nothing; another exchange finds it
/// retired; once the successor rotates, the predecessor's retry finds it
/// retired too and its sealed result is gone.
pub async fn native_generation_rotates_once<H: GrantHarness>(h: &H) {
    let (s, first) = native_session(h).await;
    let x = exchange();
    let second = native_generation(&s, "jkt-conformance", 2);
    let window = ms(Timestamp::now() + Duration::from_secs(30));
    let rotate = |successor: &NativeGeneration, exchange: NativeExchange, sealed: &[u8]| {
        let successor = successor.clone();
        let sealed = sealed.to_vec();
        async move {
            h.store()
                .rotate_native_generation(
                    NativeRotation {
                        presented: first.id,
                        exchange,
                        successor: &successor,
                        sealed: &sealed,
                        redeliver_until: window,
                    },
                    ctx(),
                )
                .await
                .unwrap()
        }
    };

    assert_eq!(
        rotate(&second, x, b"sealed-second").await,
        NativeRotationOutcome::Rotated
    );
    let rotated = presented(h, &first.credential_hashes[0]).await.unwrap();
    assert_eq!(
        rotated.state,
        NativeGenerationState::Rotated {
            exchange: x,
            successor: second.id,
            redeliver_until: window,
            sealed: Some(b"sealed-second".to_vec()),
        }
    );
    for hash in &second.credential_hashes {
        let found = presented(h, hash).await.unwrap();
        assert_eq!(found.generation, second.id);
        assert_eq!(found.state, NativeGenerationState::Current);
    }

    // The retry brings another successor: it is answered the first one's
    // sealed result, and its own successor is never stored.
    let branch = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        rotate(&branch, x, b"sealed-branch").await,
        NativeRotationOutcome::Redeliver(b"sealed-second".to_vec())
    );
    assert!(presented(h, &branch.credential_hashes[0]).await.is_none());

    let other = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        rotate(&other, exchange(), b"sealed-other").await,
        NativeRotationOutcome::Retired
    );
    assert!(presented(h, &other.credential_hashes[0]).await.is_none());

    // The successor in use retires its predecessor's redelivery.
    let third = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        h.store()
            .rotate_native_generation(
                NativeRotation {
                    presented: second.id,
                    exchange: exchange(),
                    successor: &third,
                    sealed: b"sealed-third",
                    redeliver_until: window,
                },
                ctx(),
            )
            .await
            .unwrap(),
        NativeRotationOutcome::Rotated
    );
    let late = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        rotate(&late, x, b"sealed-late").await,
        NativeRotationOutcome::Retired
    );
    let NativeGenerationState::Rotated { sealed, .. } = presented(h, &first.credential_hashes[1])
        .await
        .unwrap()
        .state
    else {
        panic!("the first generation rotated");
    };
    assert_eq!(
        sealed, None,
        "a used successor left its predecessor's result"
    );
}

/// After its window, a rotated generation's retry of the same exchange finds
/// it retired: a saved result is never delivered late.
pub async fn native_redelivery_ends_with_its_window<H: GrantHarness>(h: &H) {
    let (s, first) = native_session(h).await;
    let x = exchange();
    let second = native_generation(&s, "jkt-conformance", 2);
    let passed = ms(Timestamp::now() - Duration::from_secs(1));
    fn rotation<'a>(
        presented: Uuid,
        exchange: NativeExchange,
        successor: &'a NativeGeneration,
        redeliver_until: Timestamp,
    ) -> NativeRotation<'a> {
        NativeRotation {
            presented,
            exchange,
            successor,
            sealed: b"sealed",
            redeliver_until,
        }
    }
    let rotation = |successor| rotation(first.id, x, successor, passed);
    assert_eq!(
        h.store()
            .rotate_native_generation(rotation(&second), ctx())
            .await
            .unwrap(),
        NativeRotationOutcome::Rotated
    );
    let retry = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        h.store()
            .rotate_native_generation(rotation(&retry), ctx())
            .await
            .unwrap(),
        NativeRotationOutcome::Retired
    );
}

/// Concurrent rotations of one generation under one exchange: one rotates,
/// every other is answered its sealed result, and only that one successor is
/// stored. Under different exchanges the others find it retired.
pub async fn concurrent_native_rotation<H: GrantHarness>(h: &H) {
    for same_exchange in [true, false] {
        let (s, first) = native_session(h).await;
        let x = exchange();
        let successors: Vec<_> = (0..4)
            .map(|_| native_generation(&s, "jkt-conformance", 2))
            .collect();
        let sealed: Vec<Vec<u8>> = (0..4).map(|i| vec![i as u8; 8]).collect();
        let window = ms(Timestamp::now() + Duration::from_secs(30));
        let exchanges: Vec<_> = (0..4)
            .map(|_| if same_exchange { x } else { exchange() })
            .collect();
        let rotate = |i: usize| {
            h.store().rotate_native_generation(
                NativeRotation {
                    presented: first.id,
                    exchange: exchanges[i],
                    successor: &successors[i],
                    sealed: &sealed[i],
                    redeliver_until: window,
                },
                ctx(),
            )
        };
        let (a, b, c, d) = tokio::join!(rotate(0), rotate(1), rotate(2), rotate(3));
        let outcomes: Vec<_> = [a, b, c, d].into_iter().map(Result::unwrap).collect();
        let winners: Vec<usize> = (0..4)
            .filter(|i| outcomes[*i] == NativeRotationOutcome::Rotated)
            .collect();
        assert_eq!(winners.len(), 1, "{outcomes:?}");
        let won = winners[0];
        for (i, outcome) in outcomes.iter().enumerate() {
            let stored = presented(h, &successors[i].credential_hashes[0])
                .await
                .is_some();
            assert_eq!(stored, i == won, "successor {i} of {outcomes:?}");
            if i != won {
                let expected = if same_exchange {
                    NativeRotationOutcome::Redeliver(sealed[won].clone())
                } else {
                    NativeRotationOutcome::Retired
                };
                assert_eq!(outcome, &expected);
            }
        }
    }
}

/// Ending a session ends its native generations: no credential names one,
/// and a rotation in flight finds the session ended and stores nothing.
pub async fn native_generations_end_with_their_session<H: GrantHarness>(h: &H) {
    let (s, first) = native_session(h).await;
    h.store().delete_session(s.id, &end(), ctx()).await.unwrap();
    assert!(presented(h, &first.credential_hashes[0]).await.is_none());
    let successor = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        h.store()
            .rotate_native_generation(
                NativeRotation {
                    presented: first.id,
                    exchange: exchange(),
                    successor: &successor,
                    sealed: b"sealed",
                    redeliver_until: ms(Timestamp::now() + Duration::from_secs(30)),
                },
                ctx(),
            )
            .await
            .unwrap(),
        NativeRotationOutcome::Ended
    );
    assert!(
        presented(h, &successor.credential_hashes[0])
            .await
            .is_none()
    );
}

/// A fresh key of `bytes.len()` bytes no other scenario uses.
fn fresh_bytes(len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// `grants` as another session's: every record under a fresh key, the links
/// between them (a rotation's replacement, a generation's successor) kept.
fn rekeyed<O: Clone>(grants: &SessionGrants<O>, session: SessionId) -> SessionGrants<O> {
    use std::collections::HashMap;
    let tokens: HashMap<Uuid, Uuid> = grants
        .refresh_tokens
        .iter()
        .map(|t| (t.id, Uuid::now_v7()))
        .collect();
    let generations: HashMap<Uuid, Uuid> = grants
        .native_generations
        .iter()
        .map(|g| (g.generation.id, Uuid::now_v7()))
        .collect();
    let mut moved = grants.clone();
    moved.session = session;
    for token in &mut moved.refresh_tokens {
        token.id = tokens[&token.id];
        token.token_hash = fresh_bytes(token.token_hash.len());
        token.replaced_by = token.replaced_by.map(|r| tokens[&r]);
        token.session_id = session;
    }
    for code in &mut moved.authorization_codes {
        code.code_hash = fresh_bytes(code.code_hash.len());
        code.authentication.session = session;
    }
    for stored in &mut moved.native_generations {
        stored.generation.id = generations[&stored.generation.id];
        stored.generation.session_id = session;
        for hash in &mut stored.generation.credential_hashes {
            *hash = fresh_bytes(hash.len());
        }
        stored.generation.credential_hashes.sort();
        if let NativeGenerationState::Rotated { successor, .. } = &mut stored.state {
            *successor = generations[successor];
        }
    }
    moved
}

/// A session's grants are exported as stored, revoked, used and rotated ones
/// included, and restore exactly: into a session holding none they are written
/// as given, a repeat writes nothing, a different record under a stored key is
/// a conflict that writes nothing, and a grant naming another session than the
/// one it moves with is refused.
pub async fn session_grants_move_as_stored<H: GrantHarness>(h: &H) {
    let resource = h.resource().await;
    let s = session(h.owner().await);
    let family = Uuid::now_v7();
    let first = refresh(&s, family, resource);
    // The redemption stores `s` and its token, and leaves the code used in
    // the grants of the session that authorized it.
    let code = code(h, s.profile_id.clone(), resource).await;
    let authorizing = code.authentication.session;
    h.store().create_auth_code(&code, ctx()).await.unwrap();
    // The session's first native generation commits with the session.
    let generation = native_generation(&s, "jkt-conformance", 2);
    assert_eq!(
        h.store()
            .redeem_auth_code(
                &code.code_hash,
                &s,
                &first,
                ctx().issuing(generation.clone())
            )
            .await
            .unwrap(),
        AuthCodeRedemption::Redeemed
    );
    let second = refresh(&s, family, resource);
    let grace = ms(Timestamp::now() + Duration::from_secs(30));
    assert!(
        h.store()
            .rotate_refresh_token(first.id, &second, grace, ctx())
            .await
            .unwrap()
    );
    let successor = native_generation(&s, "jkt-conformance", 1);
    assert_eq!(
        h.store()
            .rotate_native_generation(
                NativeRotation {
                    presented: generation.id,
                    exchange: exchange(),
                    successor: &successor,
                    sealed: b"sealed",
                    redeliver_until: grace,
                },
                ctx(),
            )
            .await
            .unwrap(),
        NativeRotationOutcome::Rotated
    );

    let held = h.store().export_session_grants(s.id).await.unwrap();
    assert_eq!(held.session, s.id);
    assert_eq!(held.refresh_tokens.len(), 2);
    let rotated = held
        .refresh_tokens
        .iter()
        .find(|t| t.id == first.id)
        .unwrap();
    assert!(rotated.revoked);
    assert_eq!(rotated.replaced_by, Some(second.id));
    assert_eq!(held.native_generations.len(), 2);
    assert!(held.native_generations.iter().any(|g| {
        g.generation.id == generation.id
            && matches!(&g.state, NativeGenerationState::Rotated { successor: n, .. } if *n == successor.id)
    }));
    let codes = h.store().export_session_grants(authorizing).await.unwrap();
    assert_eq!(codes.authorization_codes.len(), 1);
    assert!(codes.authorization_codes[0].used);
    assert_eq!(codes.authorization_codes[0].session_id, Some(s.id));

    // A session restored without grants takes them as given.
    let target = session(s.profile_id.clone());
    h.store()
        .create_session_atomic(&target, 0, None, ctx())
        .await
        .unwrap();
    let mut moved = rekeyed(&held, target.id);
    moved
        .authorization_codes
        .extend(rekeyed(&codes, target.id).authorization_codes);
    assert!(
        h.store()
            .import_session_grants(&moved, ctx())
            .await
            .unwrap()
    );
    assert_eq!(
        h.store().export_session_grants(target.id).await.unwrap(),
        sorted(moved.clone())
    );
    assert!(
        !h.store()
            .import_session_grants(&moved, ctx())
            .await
            .unwrap(),
        "a repeat writes nothing"
    );

    // A new token is written before the differing generation is found: the
    // refusal takes it back.
    let mut differing = moved.clone();
    differing
        .refresh_tokens
        .push(refresh(&target, Uuid::now_v7(), resource));
    differing.native_generations[0].generation.key_jkt = "jkt-other".into();
    let refused = h.store().import_session_grants(&differing, ctx()).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert_eq!(
        h.store().export_session_grants(target.id).await.unwrap(),
        sorted(moved.clone()),
        "a refused import writes nothing"
    );

    let mut elsewhere = rekeyed(&held, target.id);
    elsewhere.session = s.id;
    let refused = h.store().import_session_grants(&elsewhere, ctx()).await;
    assert!(matches!(refused, Err(Error::Validation(_))), "{refused:?}");
}

/// Grants in the order a store exports them.
fn sorted<O>(mut grants: SessionGrants<O>) -> SessionGrants<O> {
    grants.refresh_tokens.sort_by_key(|t| t.id);
    grants
        .authorization_codes
        .sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
    grants.native_generations.sort_by_key(|g| g.generation.id);
    grants
}

// ── Reported application sessions ──

const SITE: &str = "conformance-site";

/// A stored session `owner` signed in to client `client`, as an issued grant.
async fn issued<H: GrantHarness>(h: &H, owner: H::Owner, client: &str) -> Session<H::Owner> {
    let mut s = session(owner);
    s.client_id = Some(client.to_owned());
    h.store()
        .create_session_atomic(&s, 0, None, ctx())
        .await
        .expect("an issued session");
    s
}

fn report(
    session: SessionId,
    client: &str,
    local: &str,
    state: sid_core::models::ReportedState,
    observed: Timestamp,
) -> sid_core::models::ApplicationSessionReport {
    sid_core::models::ApplicationSessionReport {
        session_id: session,
        client_id: client.to_owned(),
        application_session: local.to_owned(),
        state,
        observed_at: ms(observed),
        received_at: ms(Timestamp::now()),
    }
}

/// What `owner`'s listing holds for local session `local`.
async fn reported<H: GrantHarness>(
    h: &H,
    owner: &H::Owner,
    local: &str,
) -> Option<sid_core::models::ReportedApplicationSession<H::Owner>> {
    h.store()
        .list_application_sessions(owner)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.application_session == local)
}

/// A site's report of a local session under a session it was given is
/// stored with its owner and listed; a local session it never reported is
/// not; another owner sees none of it. Reports of two local sessions under
/// one issued session stay apart: signing one out leaves the other.
pub async fn a_reported_session_is_listed_and_an_unreported_one_is_not<H: GrantHarness>(h: &H) {
    use sid_core::models::{ReportOutcome, ReportedState::*};
    let owner = h.owner().await;
    let other = h.owner().await;
    let s = issued(h, owner.clone(), SITE).await;
    let t0 = Timestamp::now() - Duration::from_mins(5);
    for local in ["first", "second"] {
        assert_eq!(
            h.store()
                .report_application_session(&report(s.id, SITE, local, SignedIn, t0), ctx())
                .await
                .unwrap(),
            ReportOutcome::Recorded
        );
    }
    let first = reported(h, &owner, "first").await.expect("listed");
    assert_eq!(first.session_id, s.id);
    assert_eq!(first.owner, owner);
    assert_eq!(first.client_id, SITE);
    assert_eq!(first.state, SignedIn);
    assert_eq!(first.observed_at, ms(t0));
    assert!(reported(h, &owner, "never-reported").await.is_none());
    assert!(
        h.store()
            .list_application_sessions(&other)
            .await
            .unwrap()
            .is_empty()
    );

    h.store()
        .report_application_session(&report(s.id, SITE, "first", SignedOut, t0), ctx())
        .await
        .unwrap();
    assert_eq!(reported(h, &owner, "first").await.unwrap().state, SignedOut);
    assert_eq!(reported(h, &owner, "second").await.unwrap().state, SignedIn);
}

/// Only the session's own client reports it: another client's report of
/// it, live or after its end, is `NotFound` and changes nothing, and so is
/// a report of a session never issued.
pub async fn only_the_sessions_client_reports_it<H: GrantHarness>(h: &H) {
    use sid_core::models::{ReportOutcome, ReportedState::*};
    let owner = h.owner().await;
    let s = issued(h, owner.clone(), SITE).await;
    let now = Timestamp::now();
    for state in [SignedIn, SignedOut] {
        assert_eq!(
            h.store()
                .report_application_session(&report(s.id, "other-site", "x", state, now), ctx())
                .await
                .unwrap(),
            ReportOutcome::NotFound
        );
    }
    assert_eq!(
        h.store()
            .report_application_session(
                &report(SessionId::generate(), SITE, "x", SignedIn, now),
                ctx()
            )
            .await
            .unwrap(),
        ReportOutcome::NotFound
    );
    h.store()
        .report_application_session(&report(s.id, SITE, "own", SignedIn, now), ctx())
        .await
        .unwrap();
    h.store().delete_session(s.id, &end(), ctx()).await.unwrap();
    assert_eq!(
        h.store()
            .report_application_session(&report(s.id, "other-site", "own", SignedOut, now), ctx())
            .await
            .unwrap(),
        ReportOutcome::NotFound
    );
    assert!(
        h.store()
            .list_application_sessions(&owner)
            .await
            .unwrap()
            .iter()
            .all(|r| r.client_id == SITE),
        "no other client's report is stored"
    );
}

/// A sign-out is final for its local session: a later, equal-time or
/// replayed sign-in leaves it signed out; a repeated sign-in is a new
/// observation only when observed later; an ended session takes no
/// sign-in but keeps its reports readable and takes a final sign-out.
pub async fn a_signed_out_session_stays_signed_out<H: GrantHarness>(h: &H) {
    use sid_core::models::{ReportOutcome, ReportedState::*};
    let owner = h.owner().await;
    let s = issued(h, owner.clone(), SITE).await;
    let t0 = Timestamp::now() - Duration::from_mins(10);
    let send = |local: &'static str, state, at| {
        let r = report(s.id, SITE, local, state, at);
        async move { h.store().report_application_session(&r, ctx()).await }
    };
    send("a", SignedIn, t0).await.unwrap();
    assert_eq!(
        send("a", SignedIn, t0).await.unwrap(),
        ReportOutcome::Unchanged,
        "a replayed observation is not fresh"
    );
    assert_eq!(
        send("a", SignedIn, t0 + Duration::from_mins(1))
            .await
            .unwrap(),
        ReportOutcome::Recorded
    );
    // A sign-out observed earlier than the stored sign-in still ends it.
    assert_eq!(
        send("a", SignedOut, t0).await.unwrap(),
        ReportOutcome::Recorded
    );
    for at in [t0, t0 + Duration::from_mins(5)] {
        assert_eq!(
            send("a", SignedIn, at).await.unwrap(),
            ReportOutcome::Unchanged
        );
    }
    assert_eq!(reported(h, &owner, "a").await.unwrap().state, SignedOut);

    send("b", SignedIn, t0).await.unwrap();
    h.store().delete_session(s.id, &end(), ctx()).await.unwrap();
    assert_eq!(
        send("b", SignedIn, t0 + Duration::from_mins(2))
            .await
            .unwrap(),
        ReportOutcome::SessionEnded,
        "a sign-in never revives an ended session"
    );
    assert_eq!(reported(h, &owner, "b").await.unwrap().state, SignedIn);
    assert_eq!(
        send("b", SignedOut, t0).await.unwrap(),
        ReportOutcome::Recorded
    );
    assert_eq!(reported(h, &owner, "b").await.unwrap().state, SignedOut);
    assert_eq!(
        send("c", SignedOut, t0).await.unwrap(),
        ReportOutcome::NotFound,
        "an ended session is this client's only through what it stored"
    );
}

/// Concurrent reports of one new local session store it once, and a
/// sign-out racing a sign-in of it ends signed out whatever the order.
pub async fn concurrent_reports_of_one_session_store_it_once<H: GrantHarness>(h: &H) {
    use sid_core::models::ReportedState::*;
    let owner = h.owner().await;
    let s = issued(h, owner.clone(), SITE).await;
    let t0 = Timestamp::now() - Duration::from_mins(1);
    const ROUNDS: usize = 8;
    const WRITERS: usize = 8;
    for round in 0..ROUNDS {
        let local = format!("racing-{round}");
        // Every writer reports the same new local session at once; one of
        // them signs it out.
        let reports: Vec<_> = (0..WRITERS)
            .map(|i| {
                let state = if i == WRITERS / 2 {
                    SignedOut
                } else {
                    SignedIn
                };
                report(s.id, SITE, &local, state, t0)
            })
            .collect();
        let results = futures::future::join_all(
            reports
                .iter()
                .map(|r| h.store().report_application_session(r, ctx())),
        )
        .await;
        for result in results {
            result.expect("each report commits or changes nothing");
        }
        let listed: Vec<_> = h
            .store()
            .list_application_sessions(&owner)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.application_session == local)
            .collect();
        assert_eq!(listed.len(), 1, "one stored local session: {listed:?}");
        assert_eq!(listed[0].state, SignedOut);
    }
}
