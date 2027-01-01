// SPDX-License-Identifier: AGPL-3.0-only
//! Profile revocation: one transition that stores the profile's revoked
//! status and ends what it holds (sessions with what each owes, PATs,
//! credentials, consents with their claim grants), keeping the revoked
//! records; a profile changed since it was read is not revoked over.

use sid_core::models::consent::{ClaimType, ConsentMode, ConsentRecord, ConsentStatus};
use sid_core::models::credential::CredentialStatus;
use sid_core::models::{
    Credential, CredentialType, MagicLinkSession, PasswordResetSession, PatStatus,
    PersonalAccessToken, Principal, PrincipalAssignmentFence, PrincipalType, Profile, ProfileId,
    ProfileStatus, ResetSessionId, ResetSessionStatus, SignInProof, UpstreamIdentity,
    UpstreamLinkFence,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::application::grant_resource;
use super::{
    create_test_profile, create_test_session, opaque_password, test_audit, test_session_end,
};

/// A stored profile holding one session, one PAT, one credential and one
/// active consent, as read back from the store.
struct Holdings {
    profile: Profile,
    session: sid_core::models::Session,
    pat: PersonalAccessToken,
    credential: Credential,
    consent: ConsentRecord,
}

async fn holdings(backend: &dyn StorageBackend) -> Holdings {
    let profile = create_test_profile("revoked");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    let session = create_test_session(profile.id);
    backend
        .create_session(&session, test_audit())
        .await
        .unwrap();
    let tag = Uuid::now_v7().simple().to_string();
    let pat = PersonalAccessToken::new(
        profile.id,
        "ci",
        format!("hash{tag}"),
        format!("sid_{}", &tag[..8]),
        vec!["openid".to_string()],
    );
    backend.create_pat(&pat, None, test_audit()).await.unwrap();
    let credential = Credential::new(profile.id, CredentialType::Totp, vec![7u8; 20], None);
    backend
        .create_credential(&credential, test_audit())
        .await
        .unwrap();
    let mut consent = ConsentRecord::new(profile.id, format!("rp-{tag}"));
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
    consent.grant_scopes(grant_resource(backend).await, &["openid".to_owned()]);
    consent.as_requested().unwrap().grant();
    backend
        .create_consent(&consent, test_audit())
        .await
        .unwrap();
    let profile = backend.get_profile(profile.id).await.unwrap().unwrap();
    Holdings {
        profile,
        session,
        pat,
        credential,
        consent,
    }
}

/// The revoked status, the ended session with what it owes, the revoked PAT,
/// credential and consent all land in one transition, and the revoked
/// records are kept rather than erased.
pub async fn test_revoke_profile_ends_everything_in_one_transition(backend: &dyn StorageBackend) {
    let h = holdings(backend).await;
    let mut revoked = h.profile.clone();
    revoked.status = ProfileStatus::Suspended;
    let end = test_session_end();

    let result = backend
        .revoke_profile(&revoked, &end, "admin", test_audit())
        .await
        .unwrap()
        .expect("revoked over the revision it read");

    assert_eq!(result.sessions.len(), 1);
    assert_eq!(result.sessions[0].id, h.session.id);
    assert_eq!(
        (result.pats, result.credentials, result.consents),
        (1, 1, 1)
    );
    let stored = backend.get_profile(h.profile.id).await.unwrap().unwrap();
    assert_eq!(stored.status, ProfileStatus::Suspended);
    assert!(backend.get_session(h.session.id).await.unwrap().is_none());
    for owed in end.owed_by(&result.sessions[0], &Default::default()) {
        assert!(backend.get_work(owed.id).await.unwrap().is_some());
    }
    assert_eq!(
        backend.get_pat(h.pat.id).await.unwrap().unwrap().status,
        PatStatus::Revoked
    );
    let credential = backend
        .get_credentials_by_profile(h.profile.id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == h.credential.id)
        .expect("a revoked credential is kept");
    assert_eq!(credential.status, CredentialStatus::Revoked);
    let consent = backend.get_consent(h.consent.id).await.unwrap().unwrap();
    assert_eq!(consent.status, ConsentStatus::Revoked);
    // The revocation's executed fact is owed in the same transition, naming
    // the profile and what it ended.
    let relay = sid_core::models::WorkKind::new(sid_core::models::event::EVENT_RELAY_KIND).unwrap();
    let executed: Vec<sid_core::models::event::Event> = backend
        .claim_work(
            &[relay],
            "conformance",
            1000,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .into_iter()
        .filter_map(|work| {
            serde_json::from_slice::<sid_core::models::event::Event>(&work.payload).ok()
        })
        .filter(|event| {
            event.event_type == sid_core::models::event::event_types::REVOCATION_EXECUTED
                && event.data["entity_id"] == h.profile.id.to_string()
        })
        .collect();
    assert_eq!(executed.len(), 1, "{executed:?}");
    assert_eq!(
        executed[0].data["cascade"],
        serde_json::json!({
            "sessions_killed": 1,
            "pats_revoked": 1,
            "credentials_revoked": 1,
            "consents_revoked": 1,
        })
    );
}

/// A stored reset of `profile`, verified when `verified`.
async fn requested_reset(
    backend: &dyn StorageBackend,
    profile: ProfileId,
    verified: bool,
) -> PasswordResetSession {
    let mut reset = PasswordResetSession::new(
        profile,
        "issued@sid.example.com".into(),
        "issued@sid.example.com".into(),
        sid_core::models::BoundPage::own(
            "https://sid.example.com/account/reset/new".parse().unwrap(),
        ),
        [0xFC; 32],
    );
    reset.sealed_token = b"sealed".to_vec();
    backend
        .create_reset_session(&reset, test_audit())
        .await
        .unwrap();
    if verified {
        assert!(
            backend
                .verify_reset_session(reset.id, test_audit())
                .await
                .unwrap()
        );
    }
    reset
}

/// A login address assigned to `profile`, with a link mailed to it.
async fn mailed_link(backend: &dyn StorageBackend, profile: ProfileId) -> MagicLinkSession {
    let address = format!("link{}@sid.example.com", Uuid::now_v7().simple());
    backend
        .save_principal(&Principal::new_email(profile, &address), test_audit())
        .await
        .unwrap();
    let mut link = MagicLinkSession::new(
        &address,
        &address,
        sid_core::models::BoundPage::own("https://sid.example.com/account/verify".parse().unwrap()),
        "hash".into(),
    );
    link.sealed_token = b"sealed".to_vec();
    backend
        .create_magic_link_session(&link, test_audit())
        .await
        .unwrap();
    link
}

/// The links issued before a revocation end with it: a requested reset is
/// not verified, a verified one installs no password, a mailed sign-in link
/// is not redeemed, and none is mailed again. Another profile's stay, and a
/// reset requested afterwards completes.
/// Bug prevented: a former user setting a new password, or signing in, by a
/// link that outlived the revocation of everything else they held.
pub async fn test_revoke_profile_ends_issued_links(backend: &dyn StorageBackend) {
    let h = holdings(backend).await;
    let other = holdings(backend).await.profile;
    let requested = requested_reset(backend, h.profile.id, false).await;
    let verified = requested_reset(backend, h.profile.id, true).await;
    let link = mailed_link(backend, h.profile.id).await;
    let others_reset = requested_reset(backend, other.id, true).await;
    let others_link = mailed_link(backend, other.id).await;

    backend
        .revoke_profile(&h.profile, &test_session_end(), "admin", test_audit())
        .await
        .unwrap()
        .expect("revoked over the revision it read");

    for reset in [&requested, &verified] {
        let stored = backend.get_reset_session(reset.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ResetSessionStatus::Expired);
        assert!(stored.sealed_token.is_empty(), "an ended reset is mailed");
    }
    assert!(
        !backend
            .verify_reset_session(requested.id, test_audit())
            .await
            .unwrap(),
        "an ended reset is verified"
    );
    let end = test_session_end();
    let complete = |reset: ResetSessionId, profile: ProfileId, byte: u8| {
        let (password, end) = (opaque_password(profile, byte), &end);
        async move {
            backend
                .complete_password_reset(reset, &password, None, end, test_audit())
                .await
                .unwrap()
        }
    };
    assert!(complete(verified.id, h.profile.id, 1).await.is_none());
    assert!(
        !active_password(backend, h.profile.id).await,
        "an ended reset installed a password"
    );
    let stored = backend
        .get_magic_link_session(link.id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.consumed && stored.sealed_token.is_empty());
    let redeem = async |id| {
        backend
            .try_consume_magic_link_session(id, test_audit())
            .await
            .unwrap()
    };
    assert!(redeem(link.id).await.is_none(), "an ended link signs in");

    assert!(complete(others_reset.id, other.id, 2).await.is_some());
    assert!(redeem(others_link.id).await.is_some());
    let later = requested_reset(backend, h.profile.id, true).await;
    assert!(complete(later.id, h.profile.id, 3).await.is_some());
    assert!(active_password(backend, h.profile.id).await);
}

/// A sign-in that resolved the profile by its login name before a revocation
/// commits no session after it; one that resolves it afterwards does, so the
/// name still routes. Another profile's started sign-in goes on, and the
/// accounts the profile linked at upstream providers stay linked.
/// Bug prevented: a mailed code, or a sign-in under way, opening a session
/// the revocation had ended the right to.
pub async fn test_revoke_profile_ends_started_sign_ins(backend: &dyn StorageBackend) {
    let h = holdings(backend).await;
    let other = holdings(backend).await.profile;
    let idp = super::upstream::provider();
    backend
        .create_upstream_provider(&idp, test_audit())
        .await
        .unwrap();
    let linked = UpstreamIdentity::new(h.profile.id, idp.id, Uuid::now_v7().to_string());
    backend
        .create_upstream_identity(&linked, test_audit())
        .await
        .unwrap();
    let assigned = async |profile: ProfileId| {
        let address = format!("started{}@sid.example.com", Uuid::now_v7().simple());
        backend
            .save_principal(&Principal::new_email(profile, &address), test_audit())
            .await
            .unwrap();
        address
    };
    let resolve = async |address: &str| {
        let principal = backend
            .get_principal_by_value(PrincipalType::Email, address)
            .await
            .unwrap()
            .expect("the login name is kept");
        PrincipalAssignmentFence::of(&principal).expect("the login name routes")
    };
    let commits = async |proof: SignInProof<'_>, profile| {
        let session = create_test_session(profile);
        match backend
            .create_session_atomic(&session, 0, Some(proof), test_audit())
            .await
        {
            Ok(_) => true,
            Err(sid_core::Error::Fenced(_)) => false,
            Err(e) => panic!("{e:?}"),
        }
    };
    let (address, others) = (assigned(h.profile.id).await, assigned(other.id).await);
    let (started, others_started) = (resolve(&address).await, resolve(&others).await);

    backend
        .revoke_profile(&h.profile, &test_session_end(), "admin", test_audit())
        .await
        .unwrap()
        .expect("revoked over the revision it read");

    assert!(
        !commits(SignInProof::Assignment(started), h.profile.id).await,
        "a sign-in started before the revocation committed"
    );
    let current = resolve(&address).await;
    assert_eq!(current.profile, h.profile.id);
    assert!(commits(SignInProof::Assignment(current), h.profile.id).await);
    assert!(commits(SignInProof::Assignment(others_started), other.id).await);
    let link = UpstreamLinkFence::of(&linked);
    assert!(commits(SignInProof::UpstreamLink(&link), h.profile.id).await);
}

/// Whether `profile` holds a password it can sign in with.
async fn active_password(backend: &dyn StorageBackend, profile: ProfileId) -> bool {
    backend
        .get_credentials_by_profile(profile, Some(CredentialType::Opaque))
        .await
        .unwrap()
        .iter()
        .any(|c| c.status == CredentialStatus::Active)
}

/// A verified reset completing while its profile is revoked either commits
/// first, its password then revoked with the rest, or installs nothing; both
/// calls answer.
/// Bug prevented: the two waiting for each other's rows, or the new password
/// outliving the revocation it raced.
pub async fn test_reset_racing_a_revocation_leaves_no_password(backend: &dyn StorageBackend) {
    for round in 0..8 {
        let h = holdings(backend).await;
        let reset = requested_reset(backend, h.profile.id, true).await;
        let (password, end) = (opaque_password(h.profile.id, round), test_session_end());
        let (completed, revoked) = tokio::join!(
            backend.complete_password_reset(reset.id, &password, None, &end, test_audit()),
            backend.revoke_profile(&h.profile, &end, "admin", test_audit()),
        );
        completed.unwrap();
        revoked.unwrap().expect("the profile's revision is current");
        assert!(
            !active_password(backend, h.profile.id).await,
            "round {round}: a password outlived the revocation"
        );
    }
}

/// A revocation computed from a profile read before a concurrent change
/// writes nothing: the session, PAT, credential and consent stay as they were.
pub async fn test_revoke_profile_over_a_changed_profile_writes_nothing(
    backend: &dyn StorageBackend,
) {
    let h = holdings(backend).await;
    let mut edited = h.profile.clone();
    edited.given_name = Some("Edited".into());
    assert!(backend.update_profile(&edited, test_audit()).await.unwrap());
    let mut stale = h.profile.clone();
    stale.status = ProfileStatus::Suspended;

    let result = backend
        .revoke_profile(&stale, &test_session_end(), "admin", test_audit())
        .await
        .unwrap();

    assert!(result.is_none());
    let stored = backend.get_profile(h.profile.id).await.unwrap().unwrap();
    assert_eq!(stored.status, ProfileStatus::Active);
    assert!(backend.get_session(h.session.id).await.unwrap().is_some());
    assert_eq!(
        backend.get_pat(h.pat.id).await.unwrap().unwrap().status,
        PatStatus::Active
    );
    let credential = backend
        .get_credentials_by_profile(h.profile.id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == h.credential.id)
        .unwrap();
    assert_eq!(credential.status, CredentialStatus::Active);
}

/// A stored session of a new profile issued to `client` (none for an IdP
/// session).
async fn client_session(
    backend: &dyn StorageBackend,
    client: Option<&str>,
) -> sid_core::models::Session {
    let profile = create_test_profile("client_session");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    let mut session = create_test_session(profile.id);
    session.client_id = client.map(str::to_owned);
    backend
        .create_session(&session, test_audit())
        .await
        .unwrap();
    session
}

/// Ending a client's sessions ends exactly those, each with what it owes in
/// the same commit, and leaves another client's and the IdP's sessions.
pub async fn test_end_client_sessions_ends_only_that_client(backend: &dyn StorageBackend) {
    let client = format!("rp-{}", Uuid::now_v7().simple());
    let other = format!("rp-{}", Uuid::now_v7().simple());
    let issued = client_session(backend, Some(&client)).await;
    let elsewhere = client_session(backend, Some(&other)).await;
    let idp = client_session(backend, None).await;
    let end = test_session_end();

    let ended = backend
        .delete_sessions_by_client(&client, &end, test_audit())
        .await
        .unwrap();

    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].id, issued.id);
    assert!(backend.get_session(issued.id).await.unwrap().is_none());
    assert!(backend.get_session(elsewhere.id).await.unwrap().is_some());
    assert!(backend.get_session(idp.id).await.unwrap().is_some());
    for owed in end.owed_by(&ended[0], &Default::default()) {
        assert!(backend.get_work(owed.id).await.unwrap().is_some());
    }
}

/// The administrator's listing reads only valid sessions, narrows by each
/// filter given, and lists the newest first.
pub async fn test_list_active_sessions_filters(backend: &dyn StorageBackend) {
    let client = format!("rp-{}", Uuid::now_v7().simple());
    let issued = client_session(backend, Some(&client)).await;
    let idp = client_session(backend, None).await;
    let profile = create_test_profile("expired_session");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    let mut expired = create_test_session(profile.id);
    expired.client_id = Some(client.clone());
    expired.created_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(3);
    expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1);
    backend
        .create_session(&expired, test_audit())
        .await
        .unwrap();
    let now = jiff::Timestamp::now();
    let ids = |sessions: Vec<sid_core::models::Session>| {
        sessions.into_iter().map(|s| s.id).collect::<Vec<_>>()
    };

    let by_client = sid_core::models::SessionFilter {
        client_id: Some(client.clone()),
        ..Default::default()
    };
    assert_eq!(
        ids(backend.list_active_sessions(&by_client, now).await.unwrap()),
        vec![issued.id]
    );
    let by_profile = sid_core::models::SessionFilter {
        profiles: Some(vec![idp.profile_id]),
        ..Default::default()
    };
    assert_eq!(
        ids(backend
            .list_active_sessions(&by_profile, now)
            .await
            .unwrap()),
        vec![idp.id]
    );
    let none = sid_core::models::SessionFilter {
        profiles: Some(vec![]),
        ..Default::default()
    };
    assert!(
        backend
            .list_active_sessions(&none, now)
            .await
            .unwrap()
            .is_empty()
    );
    let later = sid_core::models::SessionFilter {
        client_id: Some(client),
        started_after: Some(now + jiff::SignedDuration::from_hours(1)),
        ..Default::default()
    };
    assert!(
        backend
            .list_active_sessions(&later, now)
            .await
            .unwrap()
            .is_empty()
    );
    let all = ids(backend
        .list_active_sessions(&Default::default(), now)
        .await
        .unwrap());
    assert!(all.contains(&issued.id) && all.contains(&idp.id));
    assert!(
        !all.contains(&expired.id),
        "an expired session is not active"
    );
    let pos = |id| all.iter().position(|s| *s == id).unwrap();
    assert!(pos(idp.id) < pos(issued.id), "newest first");
}

/// When sessions were active is read for the day's peak: a deleted
/// session's interval is kept when its row goes, a naturally expired one is
/// read from its row up to its expiry, one started before the window is read
/// from its start, concurrent sign-ins each count, and pruning forgets the
/// kept intervals that ended before its cut.
pub async fn test_session_activity_keeps_what_was_active(backend: &dyn StorageBackend) {
    let profile = create_test_profile("activity");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    let now = jiff::Timestamp::now();
    let since = now - jiff::SignedDuration::from_hours(6);
    let session_from = |created_hours_ago: i64, expires_in_hours: i64| {
        let mut s = create_test_session(profile.id);
        s.created_at = now - jiff::SignedDuration::from_hours(created_hours_ago);
        s.expires_at = now + jiff::SignedDuration::from_hours(expires_in_hours);
        s
    };
    // Started before the window, ended by revocation within it.
    let revoked = session_from(8, 4);
    // Expired naturally within the window; its row stays.
    let expired = session_from(5, -1);
    backend
        .create_session(&revoked, test_audit())
        .await
        .unwrap();
    backend
        .create_session(&expired, test_audit())
        .await
        .unwrap();
    // Two sign-ins at once.
    let (a, b) = (session_from(1, 2), session_from(1, 2));
    let (ra, rb) = tokio::join!(
        backend.create_session(&a, test_audit()),
        backend.create_session(&b, test_audit()),
    );
    ra.unwrap();
    rb.unwrap();
    backend
        .delete_session(revoked.id, &test_session_end(), test_audit())
        .await
        .unwrap();

    let read_at = jiff::Timestamp::now();
    let activity = backend.session_activity(since, read_at).await.unwrap();
    let near =
        |x: jiff::Timestamp, y: jiff::Timestamp| (x - y).abs() < jiff::SignedDuration::from_secs(5);
    assert!(
        activity
            .iter()
            .any(|(s, e)| near(*s, revoked.created_at) && *e <= read_at && near(*e, read_at)),
        "the revoked session's interval was kept: {activity:?}"
    );
    assert!(
        activity
            .iter()
            .any(|(s, e)| near(*s, expired.created_at) && near(*e, expired.expires_at)),
        "the expired session is read up to its expiry: {activity:?}"
    );
    assert_eq!(
        activity
            .iter()
            .filter(|(s, e)| near(*s, a.created_at) && near(*e, read_at))
            .count(),
        2,
        "both concurrent sign-ins count: {activity:?}"
    );

    let pruned = backend
        .prune_session_intervals(read_at + jiff::SignedDuration::from_secs(1), test_audit())
        .await
        .unwrap();
    assert!(pruned >= 1);
    let after = backend.session_activity(since, read_at).await.unwrap();
    assert!(
        !after.iter().any(|(s, _)| near(*s, revoked.created_at)),
        "pruning forgot the kept interval: {after:?}"
    );
}

/// Ending every session leaves none, each ended one owing its work.
pub async fn test_end_all_sessions_leaves_none(backend: &dyn StorageBackend) {
    let issued = client_session(backend, Some("rp-all")).await;
    let idp = client_session(backend, None).await;
    let end = test_session_end();

    let ended = backend
        .delete_all_sessions(&end, test_audit())
        .await
        .unwrap();

    assert!(ended.iter().any(|s| s.id == issued.id));
    assert!(ended.iter().any(|s| s.id == idp.id));
    assert!(backend.get_session(issued.id).await.unwrap().is_none());
    assert!(backend.get_session(idp.id).await.unwrap().is_none());
    for session in &ended {
        for owed in end.owed_by(session, &Default::default()) {
            assert!(backend.get_work(owed.id).await.unwrap().is_some());
        }
    }
}

/// Two revocations computed from one read race: exactly one applies, and
/// what it ended is ended once.
pub async fn test_concurrent_revocations_apply_once(backend: &dyn StorageBackend) {
    let h = holdings(backend).await;
    let mut revoked = h.profile.clone();
    revoked.status = ProfileStatus::Suspended;
    let end = test_session_end();

    let (a, b) = tokio::join!(
        backend.revoke_profile(&revoked, &end, "admin-a", test_audit()),
        backend.revoke_profile(&revoked, &end, "admin-b", test_audit()),
    );
    let applied: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();

    assert_eq!(applied.len(), 1, "one revocation applies");
    assert_eq!(applied[0].sessions.len(), 1);
    assert_eq!(applied[0].credentials, 1);
}
