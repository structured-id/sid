use std::sync::Arc;

use sid_core::models::{
    AuditEntry, NewRegistration, Principal, Profile, ProfileId, ProfileType, ResourceIndicator,
    SourceRecording,
};

use super::*;
use crate::jwt::{ACCESS_TOKEN_TYP, AccessTokenClaims, IssuedCredential, TokenSigner};

const ACCOUNT_API: &str = "https://sid.example.com/api/account";

/// A token the installation's issuer signed for the account API with
/// subject `sub`, carrying the credential kind `kind`: everything but the
/// subject and the kind is what an account API token carries.
async fn token(
    issuers: &IssuerRegistry,
    issuer: &OidcIssuer,
    sub: &str,
    kind: Option<IssuedCredential>,
) -> String {
    let now = jiff::Timestamp::now().as_second();
    let claims = AccessTokenClaims {
        sub: sub.to_owned(),
        pid: None,
        aud: vec![ACCOUNT_API.to_owned()],
        client_id: Some("account-console".into()),
        iss: issuer.canonical_url.clone(),
        exp: now + 300,
        iat: now,
        auth_time: now,
        acr: "urn:sid:acr:basic".into(),
        scope: "account".into(),
        roles: String::new(),
        sid: uuid::Uuid::now_v7().to_string(),
        amr: vec!["pwd".into()],
        jti: uuid::Uuid::now_v7().to_string(),
        cnf: None,
        act: None,
        credential_kind: kind,
    };
    issuers
        .signer(issuer)
        .await
        .unwrap()
        .sign_claims(Some(ACCESS_TOKEN_TYP), &claims)
        .unwrap()
}

/// A local Profile stored in `storage`: the subject the issuer issues for it
/// is its id.
async fn local_profile(storage: &dyn StorageBackend) -> ProfileId {
    let profile = Profile::new(Some(format!("account-{}", uuid::Uuid::now_v7().simple())));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    profile.id
}

/// The reference record of an identity an upstream issuer names `received`
/// here, registered as federated admission does.
async fn received_identity(storage: &dyn StorageBackend, received: uuid::Uuid) -> ProfileId {
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let registration = NewRegistration {
        profile: profile.clone(),
        principal: Principal::new_federated_subject(
            profile.id,
            "https://upstream.sid.example.com/i/recipient",
            &received.to_string(),
        ),
        email: None,
        phone: None,
        credential: None,
        source: None,
        instance_claim: None,
        history: None,
        enrollment: None,
        source_recording: SourceRecording::AsGiven,
        webauthn_user_handle: None,
    };
    storage
        .register_profile(&registration, AuditEntry::system("test", "record").into())
        .await
        .unwrap();
    profile.id
}

async fn verifier(
    issuers: &Arc<IssuerRegistry>,
    issuer: &OidcIssuer,
    storage: &Arc<dyn StorageBackend>,
) -> AccountApiVerifier {
    AccountApiVerifier::new(
        issuers.clone(),
        issuer.clone(),
        ResourceIndicator::parse(ACCOUNT_API).unwrap(),
        storage.clone(),
    )
    .await
    .unwrap()
}

/// An installation whose base issuer lives at its root origin signs both its
/// own session tokens and the account API's tokens under one `iss`: its
/// services still accept each as what it is.
/// Bug prevented: the verifier was picked by `iss` alone, so such an
/// installation handed its own session token to the account API verifier,
/// which refused it, and no service accepted a sign-in's token.
#[tokio::test]
async fn an_issuer_at_the_root_origin_keeps_its_session_tokens() {
    let (issuers, issuer, storage) = crate::test_support::installation().await;
    let issuers = Arc::new(issuers);
    let account = verifier(&issuers, &issuer, &storage).await;
    let (private, public) = crate::jwt::generate_signing_key_pem().unwrap();
    let jwt = crate::jwt::JwtService::new(
        private.as_bytes(),
        public.as_bytes(),
        issuer.canonical_url.clone(),
    )
    .unwrap()
    .with_account_api(Arc::new(account));

    let profile = local_profile(storage.as_ref()).await;
    let session = sid_core::models::Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let own = jwt
        .issue_access_token(
            &profile.to_string(),
            Some(&profile.to_string()),
            &[],
            &session,
            &["openid".to_string()],
            None,
            None,
        )
        .unwrap();
    assert!(matches!(
        jwt.verifier().verify(&own).await,
        Ok(crate::jwt::VerifiedAccess::Session(_))
    ));

    let account_api = token(
        &issuers,
        &issuer,
        &profile.to_string(),
        Some(IssuedCredential::AccountApi),
    )
    .await;
    assert!(matches!(
        jwt.verifier().verify(&account_api).await,
        Ok(crate::jwt::VerifiedAccess::AccountApi(_))
    ));
}

/// The account API admits only what its issuer stated to be an account API
/// credential: a token signed by the right key for the right resource but
/// stating no kind, a delegated or a client kind is refused, so another
/// issuance path's token cannot act as the user's own account access.
#[tokio::test]
async fn only_an_account_api_credential_is_admitted() {
    let (issuers, issuer, storage) = crate::test_support::installation().await;
    let issuers = Arc::new(issuers);
    let verifier = verifier(&issuers, &issuer, &storage).await;
    let sub = local_profile(storage.as_ref()).await.to_string();

    let admitted = token(&issuers, &issuer, &sub, Some(IssuedCredential::AccountApi)).await;
    verifier
        .verify(&admitted)
        .await
        .expect("an account API credential is admitted");

    for kind in [
        None,
        Some(IssuedCredential::Delegated),
        Some(IssuedCredential::Client),
    ] {
        let refused = verifier
            .verify(&token(&issuers, &issuer, &sub, kind).await)
            .await
            .expect_err("only an account API credential is admitted");
        assert!(
            matches!(refused, SidError::AuthenticationFailed(_)),
            "{kind:?}: {refused:?}"
        );
    }
}

/// The caller is the account the issuer issued the exact `sub` for: a local
/// Profile for its id, a received identity's record for its received
/// subject, and nobody for a subject issued for no account, whatever it
/// looks like.
/// Bug prevented: the received subject a federated record's token carries
/// was parsed as a ProfileId, acting for an account that does not exist, and
/// a well-formed but unissued UUID was accepted as a caller.
#[tokio::test]
async fn the_caller_is_the_owner_of_the_issued_subject() {
    let (issuers, issuer, storage) = crate::test_support::installation().await;
    let issuers = Arc::new(issuers);
    let verifier = verifier(&issuers, &issuer, &storage).await;
    let kind = Some(IssuedCredential::AccountApi);

    let local = local_profile(storage.as_ref()).await;
    let caller = verifier
        .verify(&token(&issuers, &issuer, &local.to_string(), kind).await)
        .await
        .unwrap();
    assert_eq!(caller.profile_id, local);

    let received = uuid::Uuid::now_v7();
    let record = received_identity(storage.as_ref(), received).await;
    let caller = verifier
        .verify(&token(&issuers, &issuer, &received.to_string(), kind).await)
        .await
        .unwrap();
    assert_eq!(caller.profile_id, record);
    // The record's own row id is no subject the issuer issues.
    let refused = verifier
        .verify(&token(&issuers, &issuer, &record.to_string(), kind).await)
        .await
        .expect_err("the record's row id is issued for no account");
    assert!(matches!(refused, SidError::AuthenticationFailed(_)));

    let unissued = uuid::Uuid::now_v7().to_string();
    let refused = verifier
        .verify(&token(&issuers, &issuer, &unissued, kind).await)
        .await
        .expect_err("an unissued subject acts for no one");
    assert!(matches!(refused, SidError::AuthenticationFailed(_)));
}
