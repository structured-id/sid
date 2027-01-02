use std::sync::Arc;

use secrecy::ExposeSecret as _;
use sid_authn::otp::OTP_EMAIL_KIND;
use sid_core::models::profile_email::EmailLabel;
use sid_core::models::{
    AuditEntry, MutationContext, Principal, ProfileEmail, ProfileEmailId, ProfileId,
    RevocationReason, SessionEnd, WorkKind,
};
use sid_plugin::storage::StorageBackend;
use sid_plugin::{GrantStore as _, WorkStore as _};

use super::*;
use crate::test_support::{fixed_policy, keys, sign_in, storage};

fn codes(storage: Arc<dyn StorageBackend>) -> OtpService {
    OtpService::new(storage, sid_authn::otp::CodeDelivery { keys: keys() })
}

fn attempt() -> Attempt<'static> {
    Attempt {
        client: CeremonyClient::Native,
        client_ip: None,
        context: AttemptContext::default(),
    }
}

/// A code goes only to an email address: another principal is refused on
/// its field before anything is stored.
#[tokio::test]
async fn code_is_requested_for_an_email_address() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let sign_in = sign_in(storage.clone());
    let policy = fixed_policy();
    let email = EmailSignIn::new(&sign_in, &policy);
    assert!(matches!(
        email.request_code(&codes(storage), "alice").await,
        Err(EmailSignInError::InvalidField {
            field: "principal",
            ..
        })
    ));
}

/// An address with no account gets a real pending code like any other, so
/// the answer tells nothing; its code signs nobody in.
#[tokio::test]
async fn unknown_address_gets_a_code_that_signs_nobody_in() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let sign_in = sign_in(storage.clone());
    let policy = fixed_policy();
    let email = EmailSignIn::new(&sign_in, &policy);
    let codes = codes(storage);
    let requested = email
        .request_code(&codes, "nobody@example.com")
        .await
        .unwrap();
    assert!(requested.otp_session_id.is_some());
    assert!(requested.code_length > 0);
    assert!(
        email
            .verify_code(
                &codes,
                attempt(),
                VerifyOtpRequest {
                    otp_session_id: requested.otp_session_id,
                    code: "000000".to_string(),
                },
            )
            .await
            .unwrap()
            .is_none()
    );
}

/// How the mailbox is proved.
#[derive(Debug, Clone, Copy)]
enum Mailed {
    Code,
    Link,
}

/// When the account's access is revoked.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Revoked {
    Never,
    /// After the mail was sent, before it is used.
    BeforeUse,
    /// While the sign-in it proved completes: its account is resolved, its
    /// session is not stored.
    DuringSignIn,
}

async fn revoke(storage: &dyn StorageBackend, id: ProfileId) {
    let profile = storage.get_profile(id).await.unwrap().unwrap();
    let end = SessionEnd::new(RevocationReason::Admin, "test");
    storage
        .revoke_profile(&profile, &end, "test", audit())
        .await
        .unwrap()
        .expect("revoked over the revision it read");
}

fn audit() -> MutationContext {
    AuditEntry::system("test", "mailbox").into()
}

/// The CE default policy; the first reading of it revokes `account`, if any.
struct RevokingPolicy {
    storage: Arc<dyn StorageBackend>,
    account: std::sync::Mutex<Option<ProfileId>>,
}

#[async_trait::async_trait]
impl LoginPolicySource for RevokingPolicy {
    async fn requirements(
        &self,
        client: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        let account = self.account.lock().unwrap().take();
        if let Some(id) = account {
            revoke(self.storage.as_ref(), id).await;
        }
        fixed_policy().requirements(client).await
    }
}

/// A Corporate Profile that signs in by a mailbox of its own, and its
/// address.
async fn mailbox_profile(storage: &dyn StorageBackend, name: &str) -> (ProfileId, String) {
    let mut profile = Profile::new(Some(name));
    profile.profile_type = ProfileType::Corporate;
    storage.create_profile(&profile, audit()).await.unwrap();
    let address = format!("{name}@sid.example.com");
    let now = jiff::Timestamp::now();
    let contact = ProfileEmail {
        id: ProfileEmailId::new(),
        profile_id: profile.id,
        email: address.clone(),
        label: EmailLabel::Work,
        custom_label: None,
        is_primary: true,
        verified: true,
        verified_at: Some(now),
        code_confirmed_at: None,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_profile_email(&contact, audit())
        .await
        .unwrap();
    let mut principal = Principal::new_email(profile.id, &address);
    principal.source_email_id = Some(contact.id);
    storage.save_principal(&principal, audit()).await.unwrap();
    (profile.id, address)
}

/// What was mailed to an account whose access is revoked afterwards signs
/// nobody in, and neither does a sign-in it started that completes after;
/// without a revocation it signs in, and its session is stored.
/// Bug prevented: a former holder of the mailbox's account opening it with a
/// code or link they still hold.
#[tokio::test]
async fn a_mailed_proof_ends_with_the_access_it_was_requested_under() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend.clone();
    let sign_in = sign_in(storage.clone());
    let codes = codes(storage.clone());
    let links = MagicLinkService::new(storage.clone(), keys());
    for (i, mailed) in [Mailed::Code, Mailed::Link].into_iter().enumerate() {
        for (j, revoked) in [Revoked::Never, Revoked::BeforeUse, Revoked::DuringSignIn]
            .into_iter()
            .enumerate()
        {
            let (id, address) = mailbox_profile(storage.as_ref(), &format!("box{i}{j}")).await;
            let policy = RevokingPolicy {
                storage: storage.clone(),
                account: std::sync::Mutex::new((revoked == Revoked::DuringSignIn).then_some(id)),
            };
            let email = EmailSignIn::new(&sign_in, &policy);
            let now = jiff::Timestamp::now();
            let outcome = match mailed {
                Mailed::Code => {
                    let asked = email.request_code(&codes, &address).await.unwrap();
                    let session = wire_id(asked.otp_session_id.as_ref(), "otp_session_id")
                        .unwrap()
                        .into_uuid();
                    let owed = backend
                        .claim_work(
                            &[WorkKind::new(OTP_EMAIL_KIND).unwrap()],
                            "test",
                            10,
                            std::time::Duration::from_secs(60),
                        )
                        .await
                        .unwrap();
                    let issue = uuid::Uuid::from_slice(&owed[0].payload[16..]).unwrap();
                    let sent = codes
                        .pending_delivery(session, issue, now)
                        .await
                        .unwrap()
                        .expect("a code sent to the account's mailbox");
                    if revoked == Revoked::BeforeUse {
                        revoke(storage.as_ref(), id).await;
                    }
                    let request = VerifyOtpRequest {
                        otp_session_id: asked.otp_session_id,
                        code: sent.code.expose_secret().to_owned(),
                    };
                    email.verify_code(&codes, attempt(), request).await
                }
                Mailed::Link => {
                    let page =
                        url::Url::parse("https://id.sid.example.com/account/verify").unwrap();
                    let page = sid_core::models::BoundPage::own(page);
                    let asked = email.request_link(&links, &address, page).await.unwrap();
                    let session = wire_id(asked.magic_link_id.as_ref(), "magic_link_id")
                        .unwrap()
                        .into_uuid();
                    let sent = links
                        .pending_delivery(session, now)
                        .await
                        .unwrap()
                        .expect("a link sent to the account's mailbox");
                    if revoked == Revoked::BeforeUse {
                        revoke(storage.as_ref(), id).await;
                    }
                    let request = VerifyMagicLinkRequest {
                        magic_link_id: asked.magic_link_id,
                        token: sent.token.expose_secret().to_owned(),
                    };
                    email
                        .verify_link(&links, attempt(), request)
                        .await
                        .map(Some)
                }
            };
            let expected = match (mailed, revoked) {
                (_, Revoked::Never) => matches!(outcome, Ok(Some(_))),
                (Mailed::Code, Revoked::BeforeUse) => matches!(outcome, Ok(None)),
                (Mailed::Link, Revoked::BeforeUse) => {
                    matches!(outcome, Err(EmailSignInError::LinkUsed))
                }
                (_, Revoked::DuringSignIn) => {
                    matches!(outcome, Err(EmailSignInError::SignIn(SignInError::Fenced)))
                }
            };
            assert!(expected, "{mailed:?} {revoked:?}: {:?}", outcome.err());
            assert_eq!(
                backend.list_sessions(&id).await.unwrap().len(),
                usize::from(revoked == Revoked::Never),
                "{mailed:?} {revoked:?}"
            );
        }
    }
}

/// A code session that does not exist answers as expired: a new code is
/// requested.
#[tokio::test]
async fn unknown_code_session_is_expired() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let sign_in = sign_in(storage.clone());
    let policy = fixed_policy();
    let email = EmailSignIn::new(&sign_in, &policy);
    let codes = codes(storage);
    let unknown = Some(sid_ids::OtpSessionId::generate().into());
    assert!(matches!(
        email
            .verify_code(
                &codes,
                attempt(),
                VerifyOtpRequest {
                    otp_session_id: unknown.clone(),
                    code: "000000".to_string(),
                },
            )
            .await,
        Err(EmailSignInError::CodeSessionExpired)
    ));
    assert!(matches!(
        email.resend_code(&codes, unknown.as_ref()).await,
        Err(EmailSignInError::CodeSessionExpired)
    ));
}
