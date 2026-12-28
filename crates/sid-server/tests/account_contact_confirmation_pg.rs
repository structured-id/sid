// SPDX-License-Identifier: AGPL-3.0-only
//! Confirming an existing email contact through the AccountService over
//! PostgreSQL: a code requested under a fresh sign-in goes to that contact's
//! address, and only that code, returned for that contact while it holds the
//! address, confirms it. The contact then keeps when its code was accepted,
//! the evidence a source signs about it; a retry after a lost reply answers
//! the same confirmation, and no login name is created or changed.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use sid_core::models::{AuditEntry, AuthLevel, Profile, ProfileEmailId, WorkKind};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::account::account_service_server::AccountService;
use sid_proto::sid::v1::account::*;
use sid_server::grpc::account_service::AccountServiceImpl;
use tonic::{Code, Request, Status};
use tonic_types::StatusExt;

/// The installation under test over `storage`.
struct Installation {
    storage: Arc<dyn StorageBackend>,
    account: AccountServiceImpl,
    codes: Arc<sid_authn::otp::OtpService>,
}

fn installation(storage: Arc<dyn StorageBackend>) -> Installation {
    let codes = Arc::new(sid_authn::otp::OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery {
            keys: common::test_key_manager(),
        },
    ));
    Installation {
        account: AccountServiceImpl::new(
            storage.clone(),
            codes.clone(),
            common::test_jwt().shared_verifier(),
            common::test_revocation(),
        ),
        storage,
        codes,
    }
}

/// A signed-in account holder: the bearer of a stored sign-in session.
struct Holder {
    profile: Profile,
    token: String,
}

/// The reason in `status`'s ErrorInfo.
fn reason(status: &Status) -> String {
    status
        .get_error_details()
        .error_info()
        .map(|info| info.reason.clone())
        .unwrap_or_default()
}

impl Installation {
    /// A new account whose sign-in was authenticated `minutes_ago`.
    async fn holder(&self, minutes_ago: i64) -> Holder {
        let profile = Profile::new(Some(&format!("contact{}", uuid::Uuid::now_v7().simple())));
        self.storage
            .create_profile(&profile, AuditEntry::system("test", "profile").into())
            .await
            .unwrap();
        let session = common::authenticated_session(&profile, AuthLevel::Basic, minutes_ago);
        self.storage
            .create_session(&session, AuditEntry::system("test", "session").into())
            .await
            .unwrap();
        let (token, _) = common::issue_token_with_session(
            &common::test_jwt(),
            &profile,
            &["openid".to_string()],
            session,
        );
        Holder { profile, token }
    }

    /// `message` from `holder` as the command named `key`.
    fn request<T>(holder: &Holder, key: &str, message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", holder.token).parse().unwrap(),
        );
        common::name_command(request.metadata_mut(), key);
        request
    }

    async fn add(&self, holder: &Holder, address: &str) -> sid_ids_proto::ProfileEmailId {
        self.account
            .add_email(Self::request(
                holder,
                &new_key(),
                AddEmailRequest {
                    email: address.to_string(),
                    ..Default::default()
                },
            ))
            .await
            .unwrap()
            .into_inner()
            .id
            .expect("the added email's id")
    }

    async fn request_code(
        &self,
        holder: &Holder,
        email: &sid_ids_proto::ProfileEmailId,
    ) -> Result<RequestEmailContactCodeResponse, Status> {
        self.account
            .request_email_contact_code(Self::request(
                holder,
                &new_key(),
                RequestEmailContactCodeRequest {
                    email_id: Some(email.clone()),
                },
            ))
            .await
            .map(tonic::Response::into_inner)
    }

    async fn confirm(
        &self,
        holder: &Holder,
        key: &str,
        email: &sid_ids_proto::ProfileEmailId,
        requested: &RequestEmailContactCodeResponse,
        code: &str,
    ) -> Result<sid_proto::sid::v1::ProfileEmail, Status> {
        self.account
            .confirm_email_contact_code(Self::request(
                holder,
                key,
                ConfirmEmailContactCodeRequest {
                    email_id: Some(email.clone()),
                    otp_session_id: requested.otp_session_id.clone(),
                    code: code.to_string(),
                },
            ))
            .await
            .map(tonic::Response::into_inner)
    }

    /// The code mailed for `requested`, and the address it goes to.
    async fn mailed(&self, requested: &RequestEmailContactCodeResponse) -> (String, String) {
        let session = sid_ids_proto::required(requested.otp_session_id.as_ref())
            .unwrap()
            .into_uuid();
        let owed = self
            .storage
            .claim_work(
                &[WorkKind::new(sid_authn::otp::OTP_EMAIL_KIND).unwrap()],
                "test",
                1000,
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        for work in owed
            .iter()
            .filter(|work| work.payload[..16] == *session.as_bytes())
        {
            let issue = uuid::Uuid::from_slice(&work.payload[16..]).unwrap();
            if let Some(pending) = self
                .codes
                .pending_delivery(session, issue, jiff::Timestamp::now())
                .await
                .unwrap()
            {
                use secrecy::ExposeSecret;
                return (pending.code.expose_secret().to_owned(), pending.destination);
            }
        }
        panic!("the contact's code is mailed");
    }

    async fn stored(
        &self,
        email: &sid_ids_proto::ProfileEmailId,
    ) -> sid_core::models::ProfileEmail {
        let id = ProfileEmailId(sid_ids_proto::required(Some(email)).unwrap().into_uuid());
        self.storage.get_profile_email(id).await.unwrap().unwrap()
    }
}

fn new_key() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// An address no other scenario uses: the scenarios share one installation.
fn address(tag: &str) -> String {
    format!("{tag}{}@sid.example.com", uuid::Uuid::now_v7().simple())
}

/// The suite's database: one PostgreSQL installation of its own; the
/// scenarios run over it with data of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contact_confirmation() {
    sid_storage::testing::in_isolated_postgres(|backend| async move {
        common::adopt_operation_period(&backend).await;
        let storage: Arc<dyn StorageBackend> = Arc::new(backend);
        the_contacts_code_confirms_it_once(installation(storage.clone())).await;
        a_wrong_code_confirms_nothing(installation(storage.clone())).await;
        concurrent_attempts_of_a_request_send_one_code(installation(storage.clone())).await;
        a_code_of_another_contact_confirms_nothing(installation(storage.clone())).await;
        a_contact_removed_since_its_code_is_not_confirmed(installation(storage.clone())).await;
        a_stale_sign_in_requests_no_code(installation(storage.clone())).await;
        a_sign_in_below_the_accounts_passkey_requests_no_code(installation(storage.clone())).await;
        another_profiles_contact_is_not_found(installation(storage)).await;
    })
    .await;
}

/// The code goes to the contact's own address; returned for it, the contact
/// is verified and keeps the time the code was accepted. A retry of that
/// confirmation after a lost reply answers it again, its time unmoved,
/// while a new command with the spent code is refused. The account's login
/// names are untouched.
async fn the_contacts_code_confirms_it_once(i: Installation) {
    let holder = i.holder(0).await;
    let mailbox = address("Contact.Box+tag");
    let email = i.add(&holder, &mailbox).await;
    let principals_before = i
        .storage
        .get_principals_by_profile(holder.profile.id)
        .await
        .unwrap();

    let requested = i.request_code(&holder, &email).await.expect("a code");
    let (code, destination) = i.mailed(&requested).await;
    assert_eq!(
        destination, mailbox,
        "the code goes to the contact's address"
    );

    let before = jiff::Timestamp::now();
    let key = new_key();
    let confirmed = i
        .confirm(&holder, &key, &email, &requested, &code)
        .await
        .expect("confirmed");
    let after = jiff::Timestamp::now();
    assert!(confirmed.verified);
    let stored = i.stored(&email).await;
    let at = stored.code_confirmed_at.expect("its code evidence");
    assert!(before <= at && at <= after);
    assert_eq!(stored.verified_at, Some(at));

    // The reply was lost: the same command answers the same confirmation.
    let retried = i
        .confirm(&holder, &key, &email, &requested, &code)
        .await
        .expect("the recorded confirmation");
    assert_eq!(retried, confirmed);
    assert_eq!(i.stored(&email).await.code_confirmed_at, Some(at));

    // A new command with the spent code is refused and moves nothing.
    let spent = i
        .confirm(&holder, &new_key(), &email, &requested, &code)
        .await
        .unwrap_err();
    assert_eq!(spent.code(), Code::InvalidArgument);
    assert_eq!(
        spent
            .get_error_details()
            .bad_request()
            .unwrap()
            .field_violations[0]
            .field,
        "code"
    );
    assert_eq!(i.stored(&email).await.code_confirmed_at, Some(at));

    assert_eq!(
        format!(
            "{:?}",
            i.storage
                .get_principals_by_profile(holder.profile.id)
                .await
                .unwrap()
        ),
        format!("{principals_before:?}"),
        "confirming a contact creates, verifies or moves no login name"
    );
}

/// Two attempts of one code request at once (a client retrying before the
/// first answered) send one code: each answers its session or that it is
/// being issued, and a later retry answers the same session.
async fn concurrent_attempts_of_a_request_send_one_code(i: Installation) {
    let holder = i.holder(0).await;
    let email = i.add(&holder, &address("raced")).await;
    let key = new_key();
    let attempt = || {
        i.account.request_email_contact_code(Installation::request(
            &holder,
            &key,
            RequestEmailContactCodeRequest {
                email_id: Some(email.clone()),
            },
        ))
    };
    let (a, b) = tokio::join!(attempt(), attempt());
    let mut sessions = Vec::new();
    for result in [a, b] {
        match result {
            Ok(answer) => sessions.push(answer.into_inner().otp_session_id),
            Err(status) => assert_eq!(reason(&status), "OPERATION_OUTCOME_UNKNOWN"),
        }
    }
    let retried = attempt().await.expect("the retry answers").into_inner();
    sessions.push(retried.otp_session_id.clone());
    assert!(sessions.iter().all(|s| *s == retried.otp_session_id));
    let session = sid_ids_proto::required(retried.otp_session_id.as_ref())
        .unwrap()
        .into_uuid();
    let owed = i
        .storage
        .claim_work(
            &[WorkKind::new(sid_authn::otp::OTP_EMAIL_KIND).unwrap()],
            "test",
            1000,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    // Earlier scenarios' mails were claimed already: what is owed now is
    // this request's alone, one code under its one session.
    assert_eq!(owed.len(), 1, "one code is mailed for the request");
    assert_eq!(owed[0].payload[..16], *session.as_bytes());
}

/// A wrong code is refused on `code` and leaves the contact unconfirmed.
async fn a_wrong_code_confirms_nothing(i: Installation) {
    let holder = i.holder(0).await;
    let email = i.add(&holder, &address("wrong")).await;
    let requested = i.request_code(&holder, &email).await.unwrap();
    let (code, _) = i.mailed(&requested).await;
    let wrong = if code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    let refused = i
        .confirm(&holder, &new_key(), &email, &requested, wrong)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::InvalidArgument);
    let stored = i.stored(&email).await;
    assert!(!stored.verified);
    assert_eq!(stored.code_confirmed_at, None);
}

/// The code of one contact, returned for another, confirms neither and is
/// not spent: a confirmation that commits nothing leaves its code usable,
/// and the contact it was sent to is confirmed with it afterwards.
async fn a_code_of_another_contact_confirms_nothing(i: Installation) {
    let holder = i.holder(0).await;
    let sent_to = i.add(&holder, &address("sent")).await;
    let other = i.add(&holder, &address("other")).await;
    let requested = i.request_code(&holder, &sent_to).await.unwrap();
    let (code, _) = i.mailed(&requested).await;
    let refused = i
        .confirm(&holder, &new_key(), &other, &requested, &code)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::InvalidArgument);
    assert_eq!(i.stored(&other).await.code_confirmed_at, None);
    assert_eq!(i.stored(&sent_to).await.code_confirmed_at, None);

    let confirmed = i
        .confirm(&holder, &new_key(), &sent_to, &requested, &code)
        .await
        .expect("the code is still its contact's");
    assert!(confirmed.verified);
}

/// A contact removed after its code was sent is not confirmed: the code
/// names the contact, and the confirmation finds it gone.
async fn a_contact_removed_since_its_code_is_not_confirmed(i: Installation) {
    let holder = i.holder(0).await;
    let email = i.add(&holder, &address("removed")).await;
    let requested = i.request_code(&holder, &email).await.unwrap();
    let (code, _) = i.mailed(&requested).await;
    i.account
        .remove_email(Installation::request(
            &holder,
            &new_key(),
            RemoveEmailRequest {
                email_id: Some(email.clone()),
            },
        ))
        .await
        .unwrap();
    let refused = i
        .confirm(&holder, &new_key(), &email, &requested, &code)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert_eq!(reason(&refused), "INVALID_STATE");
}

/// A sign-in older than the freshness window may not change contacts: it
/// gets no code, and nothing is mailed.
async fn a_stale_sign_in_requests_no_code(i: Installation) {
    let holder = i.holder(120).await;
    let email = i.add(&holder, &address("stale")).await;
    let refused = i.request_code(&holder, &email).await.unwrap_err();
    assert_eq!(reason(&refused), "MFA_REQUIRED");
    assert_eq!(
        refused.get_error_details().error_info().unwrap().metadata["continuation"],
        "reauthenticate"
    );
}

/// An account protected by a passkey, which the installation's policy counts
/// as a second factor, changes its contacts only from a sign-in at that
/// assurance: a fresh password-only sign-in gets no code and must step up.
async fn a_sign_in_below_the_accounts_passkey_requests_no_code(i: Installation) {
    let holder = i.holder(0).await;
    i.storage
        .create_credential(
            &sid_core::models::Credential::new(
                holder.profile.id,
                sid_core::models::CredentialType::WebAuthn,
                vec![7],
                None,
            ),
            AuditEntry::system("test", "credential").into(),
        )
        .await
        .unwrap();
    let email = i.add(&holder, &address("passkey")).await;
    let refused = i.request_code(&holder, &email).await.unwrap_err();
    assert_eq!(reason(&refused), "MFA_REQUIRED");
    assert_eq!(
        refused.get_error_details().error_info().unwrap().metadata["continuation"],
        "step_up"
    );
}

/// Another profile's contact is not found, as one that does not exist.
async fn another_profiles_contact_is_not_found(i: Installation) {
    let owner = i.holder(0).await;
    let stranger = i.holder(0).await;
    let email = i.add(&owner, &address("owned")).await;
    let refused = i.request_code(&stranger, &email).await.unwrap_err();
    assert_eq!(refused.code(), Code::NotFound);
    assert_eq!(reason(&refused), "EMAIL_NOT_FOUND");
}
