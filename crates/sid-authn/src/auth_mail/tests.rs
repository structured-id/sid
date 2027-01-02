// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::otp::{CodeDelivery, CodeDestination};
use secrecy::ExposeSecret;
use sid_plugin::WorkStore;
use sid_storage::sqlite::SqliteBackend;

/// What the host's delivery answers.
enum Answer {
    Sent,
    Unavailable,
    Unrenderable,
}

/// Records every mail the host is asked to send.
struct Recorded {
    answer: Answer,
    sent: std::sync::Mutex<Vec<(AuthMessage, String, String, i64)>>,
}

impl Recorded {
    fn answering(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            answer,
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
        match self.answer {
            Answer::Unavailable => {
                return Err(MailError::Unavailable(
                    "no email provider is configured".into(),
                ));
            }
            Answer::Unrenderable => return Err(MailError::Render("no such template".into())),
            Answer::Sent => {}
        }
        self.sent.lock().unwrap().push((
            mail.message,
            mail.destination.clone(),
            mail.secret.expose_secret().to_owned(),
            mail.expires_minutes,
        ));
        Ok(Some(uuid::Uuid::now_v7().to_string()))
    }
}

/// Codes over one in-memory installation, and the store holding their work.
async fn codes() -> (Arc<OtpService>, Arc<SqliteBackend>) {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let codes = Arc::new(OtpService::new(
        store.clone(),
        CodeDelivery {
            keys: crate::test_support::key_manager(),
        },
    ));
    (codes, store)
}

/// The code mails `store` owes now, claimed.
async fn owed(store: &SqliteBackend) -> Vec<ClaimedWork> {
    store
        .claim_work(
            &[WorkKind::new(OTP_EMAIL_KIND).unwrap()],
            "test",
            10,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
}

/// The code mail goes to the mailbox bound at the request with the code,
/// the same on every attempt.
#[tokio::test]
async fn code_mail_sends_the_bound_code() {
    let (codes, store) = codes().await;
    let (_, code) = codes
        .request_otp(
            OtpPurpose::SignIn,
            "key@sid.example.com",
            CodeDestination::Email("Key@sid.example.com"),
        )
        .await
        .unwrap();
    let work = owed(&store).await.remove(0);
    let recorded = Recorded::answering(Answer::Sent);
    let mail = CodeMail::new(codes, recorded.clone());

    for _ in 0..2 {
        let outcome = mail.handle(&work).await;
        assert!(matches!(outcome, WorkOutcome::Done(Some(_))), "{outcome:?}");
    }

    let sent = recorded.sent();
    assert_eq!(sent.len(), 2);
    for (message, to, secret, minutes) in sent {
        assert_eq!(message, AuthMessage::SignInCode);
        assert_eq!(to, "Key@sid.example.com");
        assert_eq!(secret, code);
        assert!(minutes >= 1);
    }
}

/// A registration's code goes out as the registration message, not as a
/// sign-in code, so the recipient is told what the code does.
#[tokio::test]
async fn registration_code_mail_says_it_is_for_registration() {
    let (codes, store) = codes().await;
    let (_, code) = codes
        .request_otp(
            OtpPurpose::Registration,
            "new@sid.example.com",
            CodeDestination::Email("New@sid.example.com"),
        )
        .await
        .unwrap();
    let work = owed(&store).await.remove(0);
    let recorded = Recorded::answering(Answer::Sent);
    let mail = CodeMail::new(codes, recorded.clone());

    assert!(matches!(
        mail.handle(&work).await,
        WorkOutcome::Done(Some(_))
    ));
    let sent = recorded.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, AuthMessage::RegistrationCode);
    assert_eq!(sent[0].1, "New@sid.example.com");
    assert_eq!(sent[0].2, code);
}

/// The mail of a replaced code sends nothing; the replacement's own mail
/// sends the new code.
#[tokio::test]
async fn replaced_code_mail_sends_nothing() {
    let (codes, store) = codes().await;
    let (pending, _) = codes
        .request_otp(
            OtpPurpose::SignIn,
            "r@sid.example.com",
            CodeDestination::Email("r@sid.example.com"),
        )
        .await
        .unwrap();
    let first = owed(&store).await.remove(0);
    let (_, resent) = codes
        .resend_otp(OtpPurpose::SignIn, &pending.session_id)
        .await
        .unwrap()
        .unwrap();
    let second = owed(&store).await.remove(0);
    let recorded = Recorded::answering(Answer::Sent);
    let mail = CodeMail::new(codes, recorded.clone());

    assert!(matches!(mail.handle(&first).await, WorkOutcome::Done(_)));
    assert!(recorded.sent().is_empty());
    assert!(matches!(
        mail.handle(&second).await,
        WorkOutcome::Done(Some(_))
    ));
    assert_eq!(recorded.sent()[0].2, resent);
}

/// Without a usable email provider the code's mail is tried again; a mail
/// the host cannot render fails for good.
#[tokio::test]
async fn code_mail_waits_for_a_provider_and_gives_up_on_rendering() {
    let (codes, store) = codes().await;
    codes
        .request_otp(
            OtpPurpose::SignIn,
            "w@sid.example.com",
            CodeDestination::Email("w@sid.example.com"),
        )
        .await
        .unwrap();
    let work = owed(&store).await.remove(0);

    let waiting = CodeMail::new(codes.clone(), Recorded::answering(Answer::Unavailable));
    assert!(matches!(waiting.handle(&work).await, WorkOutcome::Retry(_)));
    let unrenderable = CodeMail::new(codes, Recorded::answering(Answer::Unrenderable));
    assert!(matches!(
        unrenderable.handle(&work).await,
        WorkOutcome::Permanent(_)
    ));
}

/// Work that does not name a code fails for good.
#[tokio::test]
async fn code_mail_refuses_malformed_work() {
    let (codes, _) = codes().await;
    let mail = CodeMail::new(codes, Recorded::answering(Answer::Sent));
    let work = ClaimedWork {
        id: sid_core::models::WorkId::new(),
        kind: WorkKind::new(OTP_EMAIL_KIND).unwrap(),
        payload: vec![1, 2, 3],
        attempt: 1,
        max_attempts: 8,
        generation: 1,
        expires_at: None,
        created_at: Timestamp::now(),
        due_at: Timestamp::now(),
    };

    assert!(matches!(
        mail.handle(&work).await,
        WorkOutcome::Permanent(_)
    ));
}

/// The link keeps the page's own path and query and adds the session and
/// the token, encoded, under the names the reset and sign-in pages read.
/// Bug prevented: a sender naming the session `session_id`, which the pages
/// do not read, so the holder lands back on the request page.
#[test]
fn the_link_names_session_and_token_on_the_page() {
    let page = url::Url::parse("https://id.sid.example.com/account/reset?lang=en").unwrap();
    let id = uuid::Uuid::now_v7();
    let link = link(&page, id, "a&b=c+/");
    assert_eq!(link.path(), "/account/reset");
    let pairs: Vec<(String, String)> = link.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        [
            ("lang".to_owned(), "en".to_owned()),
            ("session".to_owned(), id.to_string()),
            ("token".to_owned(), "a&b=c+/".to_owned()),
        ]
    );
}

/// A page configured with its own `session` or `token` still yields one of
/// each, this session's and this token, every other pair kept in its order:
/// the pages read each as a single value. Bug prevented: the pair appended
/// beside the page's own, so the page read a list or the configured value.
#[test]
fn the_link_names_one_session_and_one_token() {
    let page = url::Url::parse(
        "https://id.sid.example.com/account/reset?lang=en&session=old&token=old&theme=dark",
    )
    .unwrap();
    let id = uuid::Uuid::now_v7();
    let link = link(&page, id, "t0k");
    let pairs: Vec<(String, String)> = link.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        [
            ("lang".to_owned(), "en".to_owned()),
            ("theme".to_owned(), "dark".to_owned()),
            ("session".to_owned(), id.to_string()),
            ("token".to_owned(), "t0k".to_owned()),
        ]
    );
}

/// A refusal by the server or the mailbox ends the work, an unknown result
/// is ambiguous, and a transient failure or a provider not configured now is
/// tried again.
#[test]
fn delivery_failures_map_to_their_outcomes() {
    for (error, expected) in [
        (DeliveryError::Rejected("550".into()), "permanent"),
        (DeliveryError::InvalidRecipient("x".into()), "permanent"),
        (DeliveryError::NotReachable, "permanent"),
        (DeliveryError::Ambiguous("timeout".into()), "ambiguous"),
        (DeliveryError::Failed("refused".into()), "retry"),
        (DeliveryError::RateLimited, "retry"),
        (DeliveryError::NotConfigured, "retry"),
        (DeliveryError::Internal("x".into()), "retry"),
    ] {
        let got = match outcome_of(error) {
            WorkOutcome::Permanent(_) => "permanent",
            WorkOutcome::Ambiguous(_) => "ambiguous",
            WorkOutcome::Retry(_) => "retry",
            WorkOutcome::Done(_) | WorkOutcome::DoneWith { .. } => "done",
            WorkOutcome::Cancelled(_) => "cancelled",
            WorkOutcome::Partial { .. } => "partial",
        };
        assert_eq!(got, expected);
    }
}
