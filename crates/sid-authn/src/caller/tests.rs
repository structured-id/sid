//! A caller exists only from a verified, current token, and its checks give
//! the same decisions whatever the entry point.

use std::sync::Arc;

use sid_core::models::{ProfileId, Session};

use super::*;
use crate::jwt::JwtService;

fn jwt() -> JwtService {
    JwtService::new(
        include_bytes!("../../tests/fixtures/test_ed25519_private.pem"),
        include_bytes!("../../tests/fixtures/test_ed25519_public.pem"),
        "https://sid.example.com".into(),
    )
    .unwrap()
}

fn revocation() -> RevocationCache {
    RevocationCache::new(
        std::time::Duration::from_secs(900),
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
    )
}

/// A signed-in session of a new Profile and its access token, with `roles`.
fn token(jwt: &JwtService, roles: &[&str]) -> (ProfileId, Session, String) {
    token_of(jwt, ProfileId::generate(), roles)
}

/// A signed-in session of `profile` and its access token, with `roles`.
fn token_of(jwt: &JwtService, profile: ProfileId, roles: &[&str]) -> (ProfileId, Session, String) {
    let session = Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let roles: Vec<String> = roles.iter().map(|r| (*r).to_owned()).collect();
    let pid = profile.to_string();
    let token = jwt
        .issue_access_token(&pid, Some(&pid), &roles, &session, &[], None, None)
        .unwrap();
    (profile, session, token)
}

// The administrator role in a verified token makes an administrator caller;
// every check admits it.
#[tokio::test]
async fn an_administrators_token_admits_administration() {
    let jwt = jwt();
    let (profile, _, token) = token(&jwt, &[ADMIN_ROLE_CLAIM]);
    let verified = authenticate_token(&token, jwt.verifier(), &revocation())
        .await
        .unwrap();
    assert_eq!(verified.source, TokenSource::Installation);
    let caller = verified.caller;
    assert_eq!(caller.profile_id, profile);
    assert!(caller.is_admin());
    assert_eq!(caller.require_admin(), Ok(()));
    assert_eq!(caller.require_self_or_admin(ProfileId::generate()), Ok(()));
    assert_eq!(caller.require_interactive(), Ok(()));
}

// The installation admits its own session's token with the account's current
// administrator assignment, whatever role the token states: a token issued
// before the role was revoked administers nothing, and one issued before it
// was granted administers. Bug prevented: a revoked administrator acting
// until its token expires, and an appointed one having to sign in again.
#[tokio::test]
async fn the_installation_reads_the_current_administrator_assignment() {
    use sid_core::models::{AuditEntry, Profile, Role, RoleAssignment, RoleAssignmentPrincipal};
    use sid_plugin::storage::StorageBackend;

    let storage = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    let jwt = jwt();
    let admitted = async |token: &str| {
        authenticate_token(token, jwt.verifier(), &revocation())
            .await
            .unwrap()
            .at_installation(&storage)
            .await
            .unwrap()
            .caller
    };

    // Stated in the token, held by no assignment: revoked since it was issued.
    let (_, _, revoked) = token(&jwt, &[ADMIN_ROLE_CLAIM]);
    assert!(!admitted(&revoked).await.is_admin());

    // Not stated in the token, assigned since it was issued.
    let profile = Profile::new(Some("appointed"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let (_, _, earlier) = token_of(&jwt, profile.id, &[]);
    assert!(!admitted(&earlier).await.is_admin());
    storage
        .create_role(
            &Role::installation_administrator(),
            AuditEntry::system("test", "role").into(),
        )
        .await
        .unwrap();
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(profile.id),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "assignment").into(),
        )
        .await
        .unwrap();
    let caller = admitted(&earlier).await;
    assert!(caller.is_admin());
    assert_eq!(caller.require_interactive(), Ok(()));
}

// Without the role the caller acts on its own Profile only.
#[tokio::test]
async fn a_users_token_admits_only_its_own_profile() {
    let jwt = jwt();
    let (profile, _, token) = token(&jwt, &[]);
    let caller = authenticate_token(&token, jwt.verifier(), &revocation())
        .await
        .unwrap()
        .caller;
    assert_eq!(caller.require_admin(), Err(CallerError::Denied));
    assert_eq!(caller.require_self_or_admin(profile), Ok(()));
    assert_eq!(
        caller.require_self_or_admin(ProfileId::generate()),
        Err(CallerError::Denied)
    );
    let own = format!("user:{profile}");
    assert_eq!(caller.require_own_subjects([own.as_str()]), Ok(()));
    assert_eq!(
        caller.require_own_subjects(["user:someone-else"]),
        Err(CallerError::Denied)
    );
}

// A token of an ended session, or one that does not verify, makes no
// caller.
#[tokio::test]
async fn no_caller_from_an_ended_or_invalid_token() {
    let jwt = jwt();
    let (_, session, token) = token(&jwt, &[ADMIN_ROLE_CLAIM]);
    let revocation = revocation();
    revocation
        .revoke_session(session.id.to_string())
        .await
        .unwrap();
    assert_eq!(
        authenticate_token(&token, jwt.verifier(), &revocation)
            .await
            .unwrap_err(),
        CallerError::Unauthenticated
    );
    assert_eq!(
        authenticate_token("not-a-token", jwt.verifier(), &revocation)
            .await
            .unwrap_err(),
        CallerError::Unauthenticated
    );
}
