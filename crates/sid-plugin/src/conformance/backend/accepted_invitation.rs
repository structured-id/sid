// SPDX-License-Identifier: AGPL-3.0-only
//! What an application's user accepted: one record per user and invite,
//! written with the code's redemption, that gives the application's own data
//! back unchanged and only while the result is still recovered.

use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::models::{
    AcceptedInvitation, ApplicationPayload, AuthCodeRedemption, AuthorizationCode,
    InvitationStanding, Invite, InviteId, InviteRedemption, MAX_APPLICATION_PAYLOAD, ProfileId,
    RefreshToken, Session,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::application::grant_resource;
use super::{create_test_profile, create_test_session, test_audit, test_invite};

/// A stored Profile.
async fn profile(backend: &dyn StorageBackend, name: &str) -> ProfileId {
    let profile = create_test_profile(name);
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    profile.id
}

fn payload(bytes: &[u8]) -> ApplicationPayload {
    ApplicationPayload::new(bytes.to_vec()).expect("within the limit")
}

/// A stored code of `holder`'s sign-in naming `invite`, and the application
/// session and refresh token it redeems into.
async fn sign_in(
    backend: &dyn StorageBackend,
    holder: ProfileId,
    invite: InviteId,
) -> (AuthorizationCode, Session, RefreshToken) {
    let client = super::stored_oauth2_client(backend, "invited").await;
    let resource = grant_resource(backend).await;
    let authorizing = create_test_session(holder);
    backend
        .create_session(&authorizing, test_audit())
        .await
        .unwrap();
    let now = Timestamp::now();
    let code = AuthorizationCode {
        code_hash: Uuid::now_v7().as_bytes().to_vec(),
        profile_id: holder,
        client_id: client.client_id.clone(),
        redirect_uri: "https://rp.sid.example.com/callback".into(),
        scopes: vec!["openid".into()],
        resource,
        code_challenge: None,
        nonce: None,
        authentication: authorizing.grant_authentication(),
        expires_at: now + Duration::from_mins(5),
        created_at: now,
        used: false,
        session_id: None,
        presentation: None,
        issuer_site: None,
        invitation_confirmation: None,
        own_use: None,
        invitation: Some(invite),
    };
    backend.create_auth_code(&code, test_audit()).await.unwrap();
    let mut session = create_test_session(holder);
    session.client_id = Some(client.client_id.clone());
    session.invitation = Some(invite);
    let token = RefreshToken {
        id: Uuid::now_v7(),
        token_hash: Uuid::now_v7().as_bytes().to_vec(),
        session_id: session.id,
        profile_id: holder,
        client_id: client.client_id,
        scopes: vec!["openid".into()],
        resource,
        expires_at: now + Duration::from_hours(24),
        created_at: now,
        revoked: false,
        replaced_by: None,
        family_id: Uuid::now_v7(),
        grace_expires_at: None,
        dpop_jkt: None,
    };
    (code, session, token)
}

/// Complete a sign-in of `holder` to the application, naming `invite`. The
/// redemption stands whether or not the acceptance does.
async fn complete(backend: &dyn StorageBackend, holder: ProfileId, invite: InviteId) {
    let (code, session, token) = sign_in(backend, holder, invite).await;
    assert_eq!(
        backend
            .redeem_auth_code(&code.code_hash, &session, &token, test_audit())
            .await
            .unwrap(),
        AuthCodeRedemption::Redeemed
    );
}

async fn stored(
    backend: &dyn StorageBackend,
    invite: &Invite,
    attached: Option<&ApplicationPayload>,
) {
    match attached {
        Some(data) => backend
            .create_invite_with_payload(invite, data, test_audit())
            .await
            .unwrap(),
        None => backend
            .create_invites(std::slice::from_ref(invite), test_audit())
            .await
            .unwrap(),
    }
}

/// Nothing is accepted until a code naming the invite is redeemed; then the
/// holder alone gets the data back byte for byte, a repeated sign-in leaves
/// the same record, and no use is spent. No data, empty data and the longest
/// data stay distinct.
/// Bug prevented: a second guest for one invitation, data lost or altered,
/// and a result available from a code nobody exchanged.
pub async fn test_acceptance_returns_the_attached_data(backend: &dyn StorageBackend) {
    let admin = profile(backend, "accept-admin").await;
    let holder = profile(backend, "accept-holder").await;
    let other = profile(backend, "accept-other").await;
    for attached in [
        None,
        Some(payload(b"")),
        Some(payload(&[0, 0xff, b'\n', b'{'])),
        Some(payload(&vec![7; MAX_APPLICATION_PAYLOAD])),
    ] {
        let invite = test_invite(admin, 1);
        stored(backend, &invite, attached.as_ref()).await;
        let read = async |who| backend.accepted_invitation(who, invite.id).await.unwrap();

        let (code, session, token) = sign_in(backend, holder, invite.id).await;
        let held = backend.get_auth_code_by_hash(&code.code_hash).await;
        assert_eq!(held.unwrap().unwrap().invitation, Some(invite.id));
        assert_eq!(read(holder).await, None, "the code was not exchanged yet");
        backend
            .redeem_auth_code(&code.code_hash, &session, &token, test_audit())
            .await
            .unwrap();
        let kept = backend.get_session(session.id).await.unwrap().unwrap();
        assert_eq!(kept.invitation, Some(invite.id));

        let (first, data) = read(holder).await.expect("accepted");
        assert_eq!((first.invite_id, first.profile_id), (invite.id, holder));
        assert_eq!(data, attached);
        assert_eq!(read(other).await, None);

        complete(backend, holder, invite.id).await;
        assert_eq!(read(holder).await, Some((first.clone(), attached.clone())));
        assert_eq!(
            backend
                .invitation_standing(holder, invite.id)
                .await
                .unwrap(),
            InvitationStanding {
                accepted_at: Some(first.accepted_at),
                ..Default::default()
            }
        );
        let unspent = backend.get_invite(invite.id).await.unwrap().unwrap();
        assert_eq!(unspent.use_count, 0);
    }
}

/// Two sign-ins of one holder completing at once leave one acceptance.
pub async fn test_concurrent_acceptances_are_one(backend: &dyn StorageBackend) {
    let admin = profile(backend, "race-admin").await;
    let holder = profile(backend, "race-holder").await;
    let invite = test_invite(admin, 1);
    stored(backend, &invite, None).await;
    let one = sign_in(backend, holder, invite.id).await;
    let two = sign_in(backend, holder, invite.id).await;
    let (a, b) = tokio::join!(
        backend.redeem_auth_code(&one.0.code_hash, &one.1, &one.2, test_audit()),
        backend.redeem_auth_code(&two.0.code_hash, &two.1, &two.2, test_audit()),
    );
    // A racing one may be told to run again; then nothing of it stands.
    assert!(a.is_ok() || b.is_ok(), "{a:?} {b:?}");
    let results = backend.export_invitation_results().await.unwrap();
    assert_eq!(results.accepted.len(), 1);
}

/// An invite that ended accepts nobody new and gives a recent acceptance
/// back; once past recovery, its acceptances and data are dropped, and no
/// later sign-in recreates them. A usable invite keeps both however old.
/// Bug prevented: application data kept for ever, and a revoked invitation
/// answering a sign-in made long after it.
pub async fn test_ended_acceptances_are_freed(backend: &dyn StorageBackend) {
    let admin = profile(backend, "ended-admin").await;
    let holder = profile(backend, "ended-holder").await;
    let late = profile(backend, "ended-late").await;
    let data = payload(b"event-42");
    let (ended, usable) = (test_invite(admin, 1), test_invite(admin, 1));
    for invite in [&ended, &usable] {
        stored(backend, invite, Some(&data)).await;
        complete(backend, holder, invite.id).await;
    }
    let read = async |who, invite: &Invite| {
        backend
            .accepted_invitation(who, invite.id)
            .await
            .unwrap()
            .map(|(_, data)| data)
    };
    backend.revoke_invite(ended.id, test_audit()).await.unwrap();
    complete(backend, late, ended.id).await;
    assert_eq!(read(late, &ended).await, None, "a revoked invite accepted");

    let now = Timestamp::now();
    assert_eq!(backend.purge_invitation_results(now).await.unwrap(), 0);
    assert_eq!(read(holder, &ended).await, Some(Some(data.clone())));

    let retention = backend.operation_period_policy().await.unwrap().retention;
    let past = now + retention + Duration::from_mins(1);
    assert_eq!(backend.purge_invitation_results(past).await.unwrap(), 1);
    assert_eq!(read(holder, &ended).await, None);
    assert_eq!(read(holder, &usable).await, Some(Some(data.clone())));
    complete(backend, holder, ended.id).await;
    assert_eq!(read(holder, &ended).await, None, "recreated by a sign-in");
    let results = backend.export_invitation_results().await.unwrap();
    assert_eq!(results.payloads, [(usable.id, data)]);
    assert_eq!(results.accepted.len(), 1);
    assert_eq!(backend.purge_invitation_results(past).await.unwrap(), 0);
}

/// A used-up invite is accepted by whom its use registered, while that
/// registration is recent, and by nobody else; its data waits for that.
/// Bug prevented: the last registration of an invite losing its result.
pub async fn test_a_used_up_invite_admits_its_registration(backend: &dyn StorageBackend) {
    let admin = profile(backend, "used-admin").await;
    let registered = profile(backend, "used-registered").await;
    let other = profile(backend, "used-other").await;
    let retention = backend.operation_period_policy().await.unwrap().retention;
    let now = Timestamp::now();
    for (redeemed_at, admitted) in [
        (now - Duration::from_mins(1), true),
        (now - retention - Duration::from_mins(1), false),
    ] {
        let invite = Invite {
            use_count: 1,
            ..test_invite(admin, 1)
        };
        stored(backend, &invite, Some(&payload(b"seat"))).await;
        let redemption = InviteRedemption {
            profile_id: registered,
            credential_id: None,
            redeemed_at,
        };
        backend
            .import_invite_redemption(invite.id, &redemption, test_audit())
            .await
            .unwrap();
        let cleared = backend.purge_invitation_results(now).await.unwrap();
        assert_eq!(cleared, u64::from(!admitted));
        complete(backend, registered, invite.id).await;
        complete(backend, other, invite.id).await;
        let accepted = async |who| {
            let read = backend.accepted_invitation(who, invite.id).await;
            read.unwrap().map(|(_, data)| data)
        };
        assert_eq!(
            accepted(registered).await,
            admitted.then(|| Some(payload(b"seat")))
        );
        assert_eq!(accepted(other).await, None);
    }
}

/// An exported acceptance is stored as recorded, a repeat writes nothing and
/// a different one under the same invite and holder is refused; a deleted
/// Profile leaves none.
pub async fn test_acceptances_move_and_end_with_their_profile(backend: &dyn StorageBackend) {
    let admin = profile(backend, "move-admin").await;
    let holder = profile(backend, "move-holder").await;
    let invite = test_invite(admin, 1);
    stored(backend, &invite, None).await;
    let accepted = AcceptedInvitation {
        invite_id: invite.id,
        profile_id: holder,
        accepted_at: "2026-05-01T10:00:00Z".parse().unwrap(),
    };
    let import =
        async |a: &AcceptedInvitation| backend.import_accepted_invitation(a, test_audit()).await;
    assert!(import(&accepted).await.unwrap());
    assert!(!import(&accepted).await.unwrap());
    let another = AcceptedInvitation {
        accepted_at: Timestamp::now(),
        ..accepted.clone()
    };
    assert!(matches!(
        import(&another).await,
        Err(sid_core::Error::Conflict(_))
    ));
    let held = backend.export_invitation_results().await.unwrap();
    assert_eq!(held.accepted, [accepted]);

    backend.delete_profile(holder, test_audit()).await.unwrap();
    let held = backend.export_invitation_results().await.unwrap();
    assert!(held.accepted.is_empty());
}
