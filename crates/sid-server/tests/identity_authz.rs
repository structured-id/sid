// SPDX-License-Identifier: AGPL-3.0-only
//! Authorization of IdentityService management RPCs: no token is refused, a
//! signed-in user may act only on their own account, an administrator on any,
//! and a personal access token never manages credentials, login handles or
//! sessions.

use crate::common;

use common::mock_storage::MockStorage;
use common::{
    TestServices, issue_admin_token, issue_token, test_profile, wire_credential_id,
    wire_principal_id,
};
use sid_core::models::{
    AuditEntry, Credential, CredentialType, Principal, PrincipalId, PrincipalType, Profile, Session,
};
use sid_proto::sid::v1::admin_service_server::AdminService;
use sid_proto::sid::v1::identity_service_server::IdentityService;
use sid_proto::sid::v1::*;
use tonic::{Code, Request};

/// `msg` from the bearer of `token` as one new command: its client names it
/// by a fresh operation key, as the account UIs' transports do.
fn authed<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// The victim's account with one credential, one login handle and one session,
/// plus a second, unrelated account.
struct Fixture {
    svc: TestServices,
    victim: Profile,
    attacker: Profile,
    credential: Credential,
    principal: Principal,
    session: Session,
}

async fn fixture() -> Fixture {
    let victim = test_profile();
    let attacker = Profile::new(Some("mallory"));
    let credential = Credential::new(victim.id, CredentialType::Totp, vec![1u8; 20], None);
    let session = Session::new(
        victim.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let storage = MockStorage::new()
        .with_profile(victim.clone())
        .with_profile(attacker.clone())
        .with_credential(credential.clone())
        .with_session(session.clone());
    let svc = TestServices::new(storage);
    let now = jiff::Timestamp::now();
    let principal = Principal {
        id: PrincipalId::new(),
        profile_id: victim.id,
        principal_type: PrincipalType::Email,
        value: "victim-authz@sid.example.com".to_string(),
        verified: true,
        verified_at: Some(now),
        verification_expires: None,
        assigned_profile_id: Some(victim.id),
        assignment_revision: 1,
        email_policy_revision: Some(sid_core::models::INSTALLATION_EMAIL_POLICY_REVISION),
        issuing_organization: None,
        is_primary: true,
        source_field: Some("email".to_string()),
        source_email_id: None,
        source_phone_id: None,
        created_at: now,
        updated_at: now,
    };
    svc.storage
        .save_principal(&principal, AuditEntry::system("test", "principal").into())
        .await
        .unwrap();
    Fixture {
        svc,
        victim,
        attacker,
        credential,
        principal,
        session,
    }
}

/// Every management RPC answers UNAUTHENTICATED without a token.
#[tokio::test]
async fn test_identity_rpcs_require_a_token() {
    let f = fixture().await;
    let id: sid_ids_proto::ProfileId = f.victim.id.into();
    let s = &f.svc.identity;
    let codes = [
        s.create_profile(Request::new(CreateProfileRequest::default()))
            .await
            .err()
            .map(|e| e.code()),
        s.get_profile(Request::new(GetProfileRequest {
            identifier: Some(get_profile_request::Identifier::Id(id.clone())),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.update_profile(Request::new(UpdateProfileRequest {
            id: Some(id.clone()),
            ..Default::default()
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.delete_profile(Request::new(DeleteProfileRequest {
            id: Some(id.clone()),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.list_profiles(Request::new(ListProfilesRequest::default()))
            .await
            .err()
            .map(|e| e.code()),
        s.list_credentials(Request::new(ListCredentialsRequest {
            profile_id: Some(id.clone()),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.revoke_credential(Request::new(RevokeCredentialRequest {
            credential_id: Some(wire_credential_id(f.credential.id)),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.list_principals(Request::new(ListPrincipalsRequest {
            profile_id: Some(id.clone()),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.list_sessions(Request::new(ListSessionsRequest {
            profile_id: Some(id.clone()),
        }))
        .await
        .err()
        .map(|e| e.code()),
        s.revoke_session(Request::new(RevokeSessionRequest {
            session_id: Some(f.session.id.into()),
        }))
        .await
        .err()
        .map(|e| e.code()),
        // Naming no Profile is not an anonymous request for nobody's: the
        // caller's own needs a caller.
        s.list_sessions(Request::new(ListSessionsRequest { profile_id: None }))
            .await
            .err()
            .map(|e| e.code()),
    ];
    for (i, code) in codes.into_iter().enumerate() {
        assert_eq!(code, Some(Code::Unauthenticated), "rpc #{i}");
    }
}

/// Regression:another signed-in user cannot read, change or delete
/// the victim's account, credentials, login handles or sessions, and nothing is
/// changed by trying.
#[tokio::test]
async fn test_identity_rpcs_refuse_a_foreign_target() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.attacker, &["openid".to_string()]);
    let id: sid_ids_proto::ProfileId = f.victim.id.into();
    let s = &f.svc.identity;
    let denied = |r: Result<(), tonic::Status>| r.err().map(|e| e.code());

    let results = [
        denied(
            s.create_profile(authed(CreateProfileRequest::default(), &token))
                .await
                .map(|_| ()),
        ),
        denied(
            s.get_profile(authed(
                GetProfileRequest {
                    identifier: Some(get_profile_request::Identifier::Id(id.clone())),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.update_profile(authed(
                UpdateProfileRequest {
                    id: Some(id.clone()),
                    given_name: Some("Owned".to_string()),
                    ..Default::default()
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.delete_profile(authed(
                DeleteProfileRequest {
                    id: Some(id.clone()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.list_profiles(authed(ListProfilesRequest::default(), &token))
                .await
                .map(|_| ()),
        ),
        denied(
            s.list_credentials(authed(
                ListCredentialsRequest {
                    profile_id: Some(id.clone()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.update_credential(authed(
                UpdateCredentialRequest {
                    credential_id: Some(wire_credential_id(f.credential.id)),
                    label: Some("owned".to_string()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.revoke_credential(authed(
                RevokeCredentialRequest {
                    credential_id: Some(wire_credential_id(f.credential.id)),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.add_principal(authed(
                AddPrincipalRequest {
                    profile_id: Some(id.clone()),
                    r#type: PrincipalType::Email as i32,
                    value: "attacker@sid.example.com".to_string(),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.list_principals(authed(
                ListPrincipalsRequest {
                    profile_id: Some(id.clone()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.remove_principal(authed(
                RemovePrincipalRequest {
                    principal_id: Some(wire_principal_id(f.principal.id)),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.list_sessions(authed(
                ListSessionsRequest {
                    profile_id: Some(id.clone()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
        denied(
            s.revoke_session(authed(
                RevokeSessionRequest {
                    session_id: Some(f.session.id.into()),
                },
                &token,
            ))
            .await
            .map(|_| ()),
        ),
    ];
    // A record named by its own id (credential, principal) that is not the
    // caller's is not found, as an unknown one: the refusal does not tell
    // that it exists. A target named by profile id is refused outright.
    const NAMED_BY_RECORD_ID: [usize; 3] = [6, 7, 10];
    for (i, code) in results.into_iter().enumerate() {
        let expected = if NAMED_BY_RECORD_ID.contains(&i) {
            Code::NotFound
        } else {
            Code::PermissionDenied
        };
        assert_eq!(code, Some(expected), "rpc #{i}");
    }

    let victim = f.svc.storage.get_profile(f.victim.id).await.unwrap();
    assert_eq!(
        victim.expect("still exists").given_name,
        f.victim.given_name
    );
    assert!(
        f.svc
            .storage
            .get_credential(f.credential.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        f.svc
            .storage
            .get_principal(f.principal.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        f.svc
            .storage
            .get_session(f.session.id)
            .await
            .unwrap()
            .is_some()
    );
}

/// The revocation facts owed now, as the relay worker claims them.
async fn revocation_facts(svc: &TestServices) -> Vec<sid_core::models::event::Event> {
    let relay = sid_core::models::WorkKind::new(sid_core::models::event::EVENT_RELAY_KIND).unwrap();
    svc.storage
        .claim_work(&[relay], "test", 100, std::time::Duration::from_secs(60))
        .await
        .unwrap()
        .into_iter()
        .map(|work| {
            serde_json::from_slice::<sid_core::models::event::Event>(&work.payload).unwrap()
        })
        .filter(|event| {
            event.event_type == sid_core::models::event::event_types::REVOCATION_EXECUTED
        })
        .collect()
}

/// `msg` from the bearer of `token` as the command named `key`.
fn keyed<T>(msg: T, token: &str, key: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_command(req.metadata_mut(), key);
    req
}

/// An administrator's revocation of another's profile, retried under the
/// same operation key as after a lost response, answers with what the first
/// commit ended, and leaves one audit record and one
/// `sid.revocation.executed.v1` fact. The audit is the administrator's
/// under administrative authority, and names the reason, the fact's
/// revocation id and what the cascade ended. Bugs prevented: a repeat
/// writing the profile and the audit again with a smaller count; an audit
/// recorded as a system action naming none of the revocation.
#[tokio::test]
async fn test_revoke_profile_retried_answers_the_first_outcome() {
    let f = fixture().await;
    let admin = issue_admin_token(&f.svc.jwt, f.attacker.id);
    let request = || {
        keyed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "admin".to_string(),
            },
            &admin,
            "revoke-once",
        )
    };

    let first = f
        .svc
        .identity
        .revoke_profile(request())
        .await
        .unwrap()
        .into_inner();
    // The fixture's one session and one credential.
    assert_eq!(first.entities_revoked, 2, "{first:?}");
    let again = f
        .svc
        .identity
        .revoke_profile(request())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.entities_revoked, first.entities_revoked);

    let facts = revocation_facts(&f.svc).await;
    assert_eq!(facts.len(), 1, "{facts:?}");
    let fact = &facts[0].data;
    assert_eq!(fact["entity_id"], f.victim.id.to_string());
    assert_eq!(fact["reason"], "admin");
    assert_eq!(fact["by"], f.attacker.id.to_string());
    assert_eq!(fact["cascade"]["sessions_killed"], 1);

    let audits = f.svc.mock_storage.revocation_audits();
    assert_eq!(audits.len(), 1, "{audits:?}");
    let audit = &audits[0];
    assert_eq!(audit.actor_id, f.attacker.id.to_string());
    assert_eq!(audit.actor_type, sid_core::models::ActorType::Admin);
    assert_eq!(audit.action, "profile.revoke");
    assert_eq!(audit.resource, f.victim.id.to_string());
    assert_eq!(audit.metadata["authority"], "admin");
    assert_eq!(audit.metadata["reason"], "admin");
    assert_eq!(audit.metadata["revocation_id"], fact["revocation_id"]);
    assert_eq!(audit.metadata["cascade"], fact["cascade"]);
}

/// A revocation whose immediate session revocation cannot be recorded after
/// its commit still answers with what it committed, and its retry under the
/// same key answers the same without a second fact; the commit owes each
/// ended session's revocation as durable work, which, once the record is
/// back, makes another process refuse the session's tokens. Bug prevented:
/// a committed revocation whose post-commit step failed either answered an
/// error its retry could never repair, or left the session's access tokens
/// accepted by other processes with nothing left to revoke them.
#[tokio::test]
async fn test_a_revocation_unrecorded_after_its_commit_is_delivered_later() {
    use sid_authn::work_runner::{WorkHandler, WorkOutcome};
    let f = fixture().await;
    let other = f.svc.restarted().await;
    let admin = issue_admin_token(&f.svc.jwt, f.attacker.id);
    let request = || {
        keyed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "admin".to_string(),
            },
            &admin,
            "revoke-unrecorded",
        )
    };

    f.svc.mock_storage.fail_admissions("revoked-session");
    let first = f
        .svc
        .identity
        .revoke_profile(request())
        .await
        .expect("the committed revocation answers")
        .into_inner();
    assert_eq!(first.entities_revoked, 2, "{first:?}");
    let again = f
        .svc
        .identity
        .revoke_profile(request())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.entities_revoked, first.entities_revoked);
    assert_eq!(revocation_facts(&f.svc).await.len(), 1);

    // The record is back; the owed revocation is delivered, as the work
    // runner delivers it.
    f.svc.mock_storage.record_admissions();
    let kind = sid_core::models::WorkKind::new(sid_core::models::SESSION_REVOCATION_KIND).unwrap();
    let owed = f
        .svc
        .storage
        .claim_work(&[kind], "test", 100, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(owed.len(), 1, "one revocation owed for the one session");
    let handler = sid_authn::session_revocation::SessionRevocationHandler::new(
        f.svc.revocation_cache.clone(),
    );
    assert!(matches!(
        handler.handle(&owed[0]).await,
        WorkOutcome::Done(_)
    ));
    assert!(
        other
            .revocation_cache
            .is_revoked("any-jti", &f.session.id.to_string())
            .await
            .unwrap(),
        "another process refuses the ended session's tokens"
    );
}

/// An owner revoking their own profile ends the very session they asked
/// from, so its retry under the same key is refused as unauthenticated
/// before any result is read; the first commit's audit is the owner's,
/// under the owner's own authority. Bug prevented: an ended session
/// reading the outcome of a command, or an owner's revocation audited as
/// an administrator's or the system's.
#[tokio::test]
async fn test_revoking_ones_own_profile_ends_the_asking_session() {
    let f = fixture().await;
    let (token, _) = common::issue_token_with_session(
        &f.svc.jwt,
        &f.victim,
        &["openid".to_string()],
        f.session.clone(),
    );
    let request = || {
        keyed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "user_requested".to_string(),
            },
            &token,
            "revoke-own",
        )
    };

    f.svc.identity.revoke_profile(request()).await.unwrap();
    let again = f
        .svc
        .identity
        .revoke_profile(request())
        .await
        .expect_err("the asking session ended");
    assert_eq!(again.code(), Code::Unauthenticated);

    let audits = f.svc.mock_storage.revocation_audits();
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0].actor_id, f.victim.id.to_string());
    assert_eq!(audits[0].actor_type, sid_core::models::ActorType::User);
    assert_eq!(audits[0].metadata["authority"], "owner");
    assert_eq!(audits[0].metadata["reason"], "user_requested");
    assert_eq!(revocation_facts(&f.svc).await.len(), 1);
}

/// Regression:another signed-in user cannot revoke the victim's profile
/// (the revocation cascade ends every session and token of the account).
#[tokio::test]
async fn test_revoke_profile_refuses_a_foreign_target() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.attacker, &["openid".to_string()]);
    let err = f
        .svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "emergency".to_string(),
            },
            &token,
        ))
        .await
        .expect_err("foreign target");
    assert_eq!(err.code(), Code::PermissionDenied);
    let victim = f.svc.storage.get_profile(f.victim.id).await.unwrap();
    assert_eq!(victim.expect("still exists").status, f.victim.status);
    assert!(
        f.svc
            .storage
            .get_session(f.session.id)
            .await
            .unwrap()
            .is_some()
    );
}

/// Revocation ends every session of a Profile, so it is never implied: a
/// request naming none is refused on the field, even from the owner.
#[tokio::test]
async fn test_revoke_profile_is_never_implied_by_the_caller() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.victim, &["openid".to_string()]);
    let err = f
        .svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: None,
                reason: "user_requested".to_string(),
            },
            &token,
        ))
        .await
        .expect_err("no profile named");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        f.svc
            .storage
            .get_session(f.session.id)
            .await
            .unwrap()
            .is_some()
    );
}

/// The owner revokes their own profile only as a user request; the
/// administrative reasons belong to administrators.
#[tokio::test]
async fn test_revoke_profile_owner_cannot_claim_an_admin_reason() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.victim, &["openid".to_string()]);
    let err = f
        .svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "emergency".to_string(),
            },
            &token,
        ))
        .await
        .expect_err("administrative reason");
    assert_eq!(err.code(), Code::PermissionDenied);
}

/// Regression: a revoked profile stays revoked. Its status refuses every
/// sign-in, so a password reset or recovery giving it a new credential
/// cannot let it in again, and its credentials are kept as revoked rather
/// than erased. Before, revocation left the profile `active` and deleted
/// its credentials, so any path that enrolled a new one revived it.
#[tokio::test]
async fn test_revoked_profile_cannot_authenticate_and_keeps_revoked_credentials() {
    let f = fixture().await;
    let admin = Profile::new(Some("admin"));
    f.svc
        .storage
        .create_profile(&admin, AuditEntry::system("test", "admin").into())
        .await
        .unwrap();
    let token = issue_admin_token(&f.svc.jwt, admin.id);
    f.svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "admin".to_string(),
            },
            &token,
        ))
        .await
        .expect("administrator revokes");

    let victim = f
        .svc
        .storage
        .get_profile(f.victim.id)
        .await
        .unwrap()
        .expect("a revoked profile is kept");
    assert!(
        !victim.status.can_authenticate(),
        "revoked profile still signs in: {:?}",
        victim.status
    );
    let credentials = f
        .svc
        .storage
        .get_credentials_by_profile(f.victim.id, None)
        .await
        .unwrap();
    let credential = credentials
        .iter()
        .find(|c| c.id == f.credential.id)
        .expect("a revoked credential is kept, not erased");
    assert!(!credential.status.is_active());
    assert!(
        f.svc
            .storage
            .get_session(f.session.id)
            .await
            .unwrap()
            .is_none()
    );
}

/// Regression: a revoked profile stays revoked after an administrator tries
/// to reactivate it. Revocation set `suspended`, which an administrator may
/// turn back into `active`, so the revoked account could sign in again.
#[tokio::test]
async fn test_a_revoked_profile_is_not_reactivated() {
    let f = fixture().await;
    let admin = Profile::new(Some("admin"));
    f.svc
        .storage
        .create_profile(&admin, AuditEntry::system("test", "admin").into())
        .await
        .unwrap();
    let token = issue_admin_token(&f.svc.jwt, admin.id);
    f.svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "admin".to_string(),
            },
            &token,
        ))
        .await
        .expect("administrator revokes");

    let reactivation = f
        .svc
        .admin
        .admin_update_profile(authed(
            AdminUpdateProfileRequest {
                profile_id: Some(f.victim.id.into()),
                profile_status: ProfileStatus::Active as i32,
                ..Default::default()
            },
            &token,
        ))
        .await;

    assert!(reactivation.is_err(), "a revoked profile was reactivated");
    let victim = f
        .svc
        .storage
        .get_profile(f.victim.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !victim.status.can_authenticate(),
        "the revoked profile signs in again: {:?}",
        victim.status
    );
}

/// Regression: revoking a profile that is being closed makes it Revoked,
/// which no administrator or cancelled closure reopens; the erasure its
/// closure owes still runs when due (closure_lifecycle). Overwriting it with
/// `suspended` let an administrator reopen it, and keeping the closing state
/// let the owner's cancellation return it to use.
#[tokio::test]
async fn test_revoking_a_closing_profile_ends_it_for_good() {
    let f = fixture().await;
    let mut closing = f
        .svc
        .storage
        .get_profile(f.victim.id)
        .await
        .unwrap()
        .unwrap();
    closing.status = sid_core::models::ProfileStatus::ClosureRequested;
    assert!(
        f.svc
            .storage
            .update_profile(&closing, AuditEntry::system("test", "closing").into())
            .await
            .unwrap()
    );
    let admin = Profile::new(Some("admin"));
    f.svc
        .storage
        .create_profile(&admin, AuditEntry::system("test", "admin").into())
        .await
        .unwrap();
    let token = issue_admin_token(&f.svc.jwt, admin.id);
    f.svc
        .identity
        .revoke_profile(authed(
            RevokeProfileRequest {
                profile_id: Some(f.victim.id.into()),
                reason: "admin".to_string(),
            },
            &token,
        ))
        .await
        .expect("administrator revokes");

    let victim = f
        .svc
        .storage
        .get_profile(f.victim.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(victim.status, sid_core::models::ProfileStatus::Revoked);
    assert!(
        f.svc
            .storage
            .get_session(f.session.id)
            .await
            .unwrap()
            .is_none()
    );
}

/// The owner reads and edits their own account, naming it or not.
#[tokio::test]
async fn test_identity_rpcs_allow_the_owner() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.victim, &["openid".to_string()]);
    let id: sid_ids_proto::ProfileId = f.victim.id.into();
    let s = &f.svc.identity;
    s.get_profile(authed(
        GetProfileRequest {
            identifier: Some(get_profile_request::Identifier::Id(id.clone())),
        },
        &token,
    ))
    .await
    .expect("own profile");
    s.update_profile(authed(
        UpdateProfileRequest {
            id: Some(id.clone()),
            given_name: Some("Alicia".to_string()),
            ..Default::default()
        },
        &token,
    ))
    .await
    .expect("own update");
    s.list_credentials(authed(
        ListCredentialsRequest {
            profile_id: Some(id.clone()),
        },
        &token,
    ))
    .await
    .expect("own credentials");
    s.list_sessions(authed(
        ListSessionsRequest {
            profile_id: Some(id),
        },
        &token,
    ))
    .await
    .expect("own sessions");

    // Naming none is the owner's own account.
    let sessions = s
        .list_sessions(authed(ListSessionsRequest { profile_id: None }, &token))
        .await
        .expect("own sessions, unnamed")
        .into_inner()
        .sessions;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, Some(f.session.id.into()));
    let principals = s
        .list_principals(authed(ListPrincipalsRequest { profile_id: None }, &token))
        .await
        .expect("own principals, unnamed")
        .into_inner()
        .principals;
    assert!(principals.iter().any(|p| p.value == f.principal.value));
}

/// An administrator lists accounts and acts on another user's account.
#[tokio::test]
async fn test_identity_rpcs_allow_an_administrator() {
    let f = fixture().await;
    let token = issue_admin_token(&f.svc.jwt, f.attacker.id);
    let s = &f.svc.identity;
    s.list_profiles(authed(ListProfilesRequest::default(), &token))
        .await
        .expect("admin lists");
    s.get_profile(authed(
        GetProfileRequest {
            identifier: Some(get_profile_request::Identifier::Id(f.victim.id.into())),
        },
        &token,
    ))
    .await
    .expect("admin reads");
    s.list_credentials(authed(
        ListCredentialsRequest {
            profile_id: Some(f.victim.id.into()),
        },
        &token,
    ))
    .await
    .expect("admin lists credentials");
}

/// A second account's claim on the victim's email; the principal keeps its
/// id, the one entity every claim refers to.
async fn share_victim_email(f: &Fixture) -> Principal {
    let mut shared = f.principal.clone();
    shared.profile_id = f.attacker.id;
    shared.verified = false;
    f.svc
        .storage
        .save_principal(&shared, AuditEntry::system("test", "principal").into())
        .await
        .unwrap();
    shared
}

fn holds(principals: &[Principal], value: &str) -> bool {
    principals.iter().any(|p| p.value == value)
}

/// A user removing an email other accounts also hold drops only their own
/// hold; the other account keeps it.
#[tokio::test]
async fn test_remove_shared_principal_drops_only_own_hold() {
    let f = fixture().await;
    let shared = share_victim_email(&f).await;
    let token = issue_token(&f.svc.jwt, &f.attacker, &["openid".to_string()]);

    f.svc
        .identity
        .remove_principal(authed(
            RemovePrincipalRequest {
                principal_id: Some(wire_principal_id(shared.id)),
            },
            &token,
        ))
        .await
        .expect("own hold");

    let victim = f
        .svc
        .storage
        .get_principals_by_profile(f.victim.id)
        .await
        .unwrap();
    assert!(
        holds(&victim, &f.principal.value),
        "the other holder lost it"
    );
    let attacker = f
        .svc
        .storage
        .get_principals_by_profile(f.attacker.id)
        .await
        .unwrap();
    assert!(!holds(&attacker, &f.principal.value));
}

/// An administrator cannot tell which of several holders to remove the
/// principal from, so nothing is removed; with a single holder it is removed.
#[tokio::test]
async fn test_admin_remove_principal_needs_a_single_holder() {
    let f = fixture().await;
    let shared = share_victim_email(&f).await;
    let admin = sid_core::models::Profile::new(Some("principal-admin"));
    f.svc
        .storage
        .create_profile(&admin, AuditEntry::system("test", "admin").into())
        .await
        .unwrap();
    let token = issue_admin_token(&f.svc.jwt, admin.id);

    let err = f
        .svc
        .identity
        .remove_principal(authed(
            RemovePrincipalRequest {
                principal_id: Some(wire_principal_id(f.principal.id)),
            },
            &token,
        ))
        .await
        .expect_err("several holders");
    assert_eq!(err.code(), Code::FailedPrecondition);
    let victim = f
        .svc
        .storage
        .get_principals_by_profile(f.victim.id)
        .await
        .unwrap();
    assert!(holds(&victim, &f.principal.value));

    // The attacker gives it up; the victim is the only holder left.
    let attacker_token = issue_token(&f.svc.jwt, &f.attacker, &["openid".to_string()]);
    f.svc
        .identity
        .remove_principal(authed(
            RemovePrincipalRequest {
                principal_id: Some(wire_principal_id(shared.id)),
            },
            &attacker_token,
        ))
        .await
        .unwrap();
    f.svc
        .identity
        .remove_principal(authed(
            RemovePrincipalRequest {
                principal_id: Some(wire_principal_id(f.principal.id)),
            },
            &token,
        ))
        .await
        .expect("single holder");
    let victim = f
        .svc
        .storage
        .get_principals_by_profile(f.victim.id)
        .await
        .unwrap();
    assert!(!holds(&victim, &f.principal.value));
}
