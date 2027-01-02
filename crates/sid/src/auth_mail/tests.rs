use super::*;
use sid_authn::auth_mail::MailError;
use sid_authn::otp::{CodeDelivery, CodeDestination, OtpPurpose, OtpService};
use sid_plugin::{StorageBackend, WorkStore};

/// Records every mail the host is asked to send, each sent.
struct Recorded {
    sent: std::sync::Mutex<Vec<(AuthMessage, String, String, i64)>>,
}

impl Recorded {
    fn sending() -> Arc<Self> {
        Arc::new(Self {
            sent: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn sent(&self) -> Vec<(AuthMessage, String, String, i64)> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl AuthMailDelivery for Recorded {
    async fn deliver(&self, mail: &OwedMail) -> Result<Option<String>, MailError> {
        self.sent.lock().unwrap().push((
            mail.message,
            mail.destination.clone(),
            mail.secret.expose_secret().to_owned(),
            mail.expires_minutes,
        ));
        Ok(Some(uuid::Uuid::now_v7().to_string()))
    }
}

fn keys() -> Arc<dyn sid_keys::KeyManager> {
    Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([0x5Au8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![0x01; 32], "key-v1")],
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    )
}

/// Codes over one in-memory installation, and the store holding their work.
async fn codes() -> (Arc<OtpService>, Arc<sid_storage::sqlite::SqliteBackend>) {
    let store = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let codes = Arc::new(OtpService::new(
        store.clone(),
        CodeDelivery { keys: keys() },
    ));
    (codes, store)
}

/// The mails of `kind` `store` owes now, claimed.
async fn owed(store: &sid_storage::sqlite::SqliteBackend, kind: &str) -> Vec<ClaimedWork> {
    store
        .claim_work(
            &[WorkKind::new(kind).unwrap()],
            "test",
            10,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
}

/// Ended mail records go after their retention; open mails and recent
/// records stay, and other kinds of work are untouched.
#[tokio::test]
async fn ended_mail_records_are_dropped_after_retention() {
    let (codes, store) = codes().await;
    codes
        .request_otp(
            OtpPurpose::SignIn,
            "p@sid.example.com",
            CodeDestination::Email("p@sid.example.com"),
        )
        .await
        .unwrap();
    let ended = owed(&store, OTP_EMAIL_KIND).await.remove(0);
    store
        .complete_work(ended.id, ended.generation, None)
        .await
        .unwrap();
    codes
        .request_otp(
            OtpPurpose::SignIn,
            "q@sid.example.com",
            CodeDestination::Email("q@sid.example.com"),
        )
        .await
        .unwrap();
    let other = NewWork::new(WorkKind::new("test.other").unwrap(), vec![]);
    store.enqueue_work(&other).await.unwrap();

    assert_eq!(
        purge_ended_mail(store.as_ref(), Timestamp::now())
            .await
            .unwrap(),
        0
    );
    let later = Timestamp::now() + MAIL_RECORD_RETENTION + SignedDuration::from_mins(1);
    assert_eq!(purge_ended_mail(store.as_ref(), later).await.unwrap(), 1);

    assert!(store.get_work(ended.id).await.unwrap().is_none());
    assert_eq!(
        owed(&store, OTP_EMAIL_KIND).await.len(),
        1,
        "an open mail was dropped"
    );
    assert!(store.get_work(other.id).await.unwrap().is_some());
}

/// Resets over one in-memory installation with an account to reset, and
/// the store holding their work.
async fn resets() -> (
    Arc<PasswordResetService>,
    Arc<sid_storage::sqlite::SqliteBackend>,
    sid_core::models::ProfileId,
) {
    let store = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let profile = sid_core::models::Profile::new(Some("reset"));
    store
        .create_profile(
            &profile,
            sid_core::models::AuditEntry::system("test", "profile").into(),
        )
        .await
        .unwrap();
    let resets = Arc::new(PasswordResetService::new(store.clone(), keys()));
    (resets, store, profile.id)
}

/// The installation's own page a reset is bound to.
fn reset_page() -> sid_core::models::BoundPage {
    let page = url::Url::parse("https://id.sid.example.com/account/reset/new").unwrap();
    sid_core::models::BoundPage::own(page)
}

/// The token a reset link carries, on the configured page.
fn link_token(link: &str) -> String {
    let link = url::Url::parse(link).unwrap();
    assert_eq!(link.path(), "/account/reset/new");
    link.query_pairs()
        .find(|(k, _)| k == "token")
        .unwrap()
        .1
        .into_owned()
}

/// A requested reset owes one mail whose work names only its session; the
/// mail goes to the mailbox bound at the request with a link that verifies
/// against the stored hash, the same link on every attempt.
#[tokio::test]
async fn reset_mail_sends_the_bound_link() {
    let (resets, store, profile) = resets().await;
    let session = resets
        .request(
            profile,
            "key@sid.example.com",
            "Key@sid.example.com",
            reset_page(),
        )
        .await
        .unwrap();
    let work = owed(&store, PASSWORD_RESET_EMAIL_KIND).await.remove(0);
    assert_eq!(work.payload, session.0.as_bytes().to_vec());
    let recorded = Recorded::sending();
    let pages = crate::test_support::action_pages(store.clone());
    let mail = ResetMail::new(resets, pages, recorded.clone());

    for _ in 0..2 {
        let outcome = mail.handle(&work).await;
        assert!(matches!(outcome, WorkOutcome::Done(Some(_))), "{outcome:?}");
    }

    let stored = store.get_reset_session(session).await.unwrap().unwrap();
    let sent = recorded.sent();
    assert_eq!(sent.len(), 2);
    let tokens: Vec<String> = sent
        .iter()
        .map(|(_, _, link, _)| link_token(link))
        .collect();
    for (message, to, _, _) in &sent {
        assert_eq!(*message, AuthMessage::PasswordReset);
        assert_eq!(to, "Key@sid.example.com");
    }
    assert_eq!(tokens[0], tokens[1], "a retry sent another link");
    assert_eq!(
        sid_authn::password_reset::token_hash(&tokens[0]),
        stored.token_hash
    );
}

/// A verified reset's mail sends nothing: the link was already used.
#[tokio::test]
async fn verified_reset_mail_sends_nothing() {
    let (resets, store, profile) = resets().await;
    let session = resets
        .request(
            profile,
            "v@sid.example.com",
            "v@sid.example.com",
            reset_page(),
        )
        .await
        .unwrap();
    let work = owed(&store, PASSWORD_RESET_EMAIL_KIND).await.remove(0);
    assert!(
        store
            .verify_reset_session(
                session,
                sid_core::models::AuditEntry::system("test", "verify").into()
            )
            .await
            .unwrap()
    );
    let recorded = Recorded::sending();
    let pages = crate::test_support::action_pages(store.clone());
    let mail = ResetMail::new(resets, pages, recorded.clone());

    assert!(matches!(mail.handle(&work).await, WorkOutcome::Done(_)));
    assert!(recorded.sent().is_empty());
}

/// A reset whose page the installation no longer serves ends without a mail:
/// its token goes neither there nor to the page in force. Bug prevented: a
/// link sent to an address the installation was moved away from.
#[tokio::test]
async fn a_reset_for_a_page_no_longer_served_sends_nothing() {
    let (resets, store, profile) = resets().await;
    let page = url::Url::parse("https://moved.example.org/account/reset/new").unwrap();
    resets
        .request(
            profile,
            "m@sid.example.com",
            "m@sid.example.com",
            sid_core::models::BoundPage::own(page),
        )
        .await
        .unwrap();
    let work = owed(&store, PASSWORD_RESET_EMAIL_KIND).await.remove(0);
    let recorded = Recorded::sending();
    let pages = crate::test_support::action_pages(store.clone());
    let mail = ResetMail::new(resets, pages, recorded.clone());

    assert!(matches!(mail.handle(&work).await, WorkOutcome::Done(_)));
    assert!(recorded.sent().is_empty());
}

/// An expired reset's link is never mailed.
#[tokio::test]
async fn expired_reset_is_not_delivered() {
    let (resets, store, profile) = resets().await;
    let session = resets
        .request(
            profile,
            "e@sid.example.com",
            "e@sid.example.com",
            reset_page(),
        )
        .await
        .unwrap();
    let expires_at = store
        .get_reset_session(session)
        .await
        .unwrap()
        .unwrap()
        .expires_at;

    assert!(
        resets
            .pending_delivery(session, expires_at)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        resets
            .pending_delivery(session, expires_at - SignedDuration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
}
