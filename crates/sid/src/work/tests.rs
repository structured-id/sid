use std::collections::BTreeSet;

use super::*;
use crate::test_support::{keys, storage};
use sid_authn::auth_mail::{AuthMailDelivery, MailError, OwedMail};

/// A delivery the assembly never calls.
struct Unused;

#[async_trait::async_trait]
impl AuthMailDelivery for Unused {
    async fn deliver(&self, _: &OwedMail) -> Result<Option<String>, MailError> {
        unreachable!("assembling the work sends no mail")
    }
}

#[async_trait::async_trait]
impl crate::invitation_delivery::InvitationMailer for Unused {
    async fn invite(
        &self,
        _: &crate::invitation_delivery::InvitationMail,
    ) -> Result<Option<String>, MailError> {
        unreachable!("assembling the work sends no mail")
    }

    async fn send(
        &self,
        _: &str,
        _: &sid_plugin::notification::RenderedMessage,
    ) -> Result<Option<String>, MailError> {
        unreachable!("assembling the work sends no mail")
    }
}

/// The TLS provider the logout client is built with, selected as a host
/// selects it; each test runs in its own process.
fn select_tls() {
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("the process selects its TLS provider once");
}

fn parts(storage: Arc<dyn StorageBackend>, links: bool) -> CeWorkParts {
    let delivery: Arc<dyn AuthMailDelivery> = Arc::new(Unused);
    let pages = crate::test_support::action_pages(storage.clone());
    let revocation = Arc::new(RevocationCache::new(
        Duration::from_secs(900),
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
    ));
    let codes = Arc::new(sid_authn::otp::OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery { keys: keys() },
    ));
    let mail = CeMail {
        codes: Arc::new(CodeMail::new(codes, delivery.clone())),
        magic_links: links.then(|| {
            Arc::new(MagicLinkMail::new(
                Arc::new(sid_authn::magic_link::MagicLinkService::new(
                    storage.clone(),
                    keys(),
                )),
                pages.clone(),
                delivery.clone(),
            ))
        }),
        resets: links.then(|| {
            Arc::new(ResetMail::new(
                Arc::new(sid_authn::password_reset::PasswordResetService::new(
                    storage.clone(),
                    keys(),
                )),
                pages.clone(),
                delivery.clone(),
            ))
        }),
        invitations: links.then(|| {
            Arc::new(InvitationDelivery::new(
                storage.clone(),
                keys(),
                pages.clone(),
                Arc::new(Unused),
            ))
        }),
    };
    CeWorkParts {
        issuers: Arc::new(IssuerRegistry::new(storage.clone(), keys())),
        closures: Arc::new(AccountClosureService::new(
            storage.clone(),
            Arc::new(
                sid_authn::revocation_cascade::RevocationCascadeService::new(
                    storage.clone(),
                    revocation.clone(),
                ),
            ),
        )),
        revocation,
        event_bus: Arc::new(sid_plugin::event_bus::InProcessEventBus::new()),
        required_receivers: Vec::new(),
        history_evaluation: None,
        issuer: "https://id.sid.example.com".into(),
        mail: Some(mail),
        site_admissions: Some(Arc::new(
            crate::federation_site::AdmissionPublications::new(
                Arc::new(crate::federation_site::FederationSite::new(
                    storage.clone(),
                    keys(),
                    Arc::new(sid_fed::recipient::Recipient::new(
                        storage.clone(),
                        sid_fed::recipient::ClassicalVerdict,
                    )),
                    sid_core::models::OrgId::generate(),
                )),
                None,
            ),
        )),
        audit_storage: AuditStorage::Kept(crate::AuditRetention::default()),
        migration_deadline_days: crate::maintenance::DEFAULT_MIGRATION_DEADLINE_DAYS,
        source: "test".into(),
        storage,
    }
}

fn kinds(work: &CeWork) -> BTreeSet<String> {
    work.handlers
        .iter()
        .map(|h| h.kind().as_str().to_owned())
        .collect()
}

/// Every kind of work a CE installation commits has its handler: an engine
/// started without one would leave that work owed forever. Sign-in and reset
/// links are owed only where they are enabled; codes always.
#[tokio::test]
async fn every_owed_kind_has_its_handler() {
    use sid_core::models::*;
    select_tls();
    let storage: Arc<dyn StorageBackend> = storage().await;
    let always = [
        LOGOUT_DELIVERY_KIND,
        event::EVENT_RELAY_KIND,
        event::EVENT_DELIVERY_KIND,
        PRINCIPAL_CONTEST_CHECK_KIND,
        SESSION_REVOCATION_KIND,
        ENROLLMENT_ADMISSION_KIND,
        OWNER_PURGE_KIND,
        sid_authn::otp::OTP_EMAIL_KIND,
        SITE_ADMISSION_PUBLICATION_KIND,
    ];
    let without = CeWork::assemble(parts(storage.clone(), false)).unwrap();
    assert_eq!(
        kinds(&without),
        always.iter().map(|k| k.to_string()).collect()
    );
    let with = CeWork::assemble(parts(storage, true)).unwrap();
    let mut all: BTreeSet<String> = always.iter().map(|k| k.to_string()).collect();
    all.insert(MAGIC_LINK_EMAIL_KIND.into());
    all.insert(PASSWORD_RESET_EMAIL_KIND.into());
    all.insert(crate::invitation_delivery::INVITE_DELIVERY_KIND.into());
    assert_eq!(kinds(&with), all);
    assert_eq!(with.handlers.len(), all.len(), "a kind has two handlers");
}

/// A host that sends no mail and runs no federation site assembles the
/// work without either: no mail is ever owed to it, and the site admission
/// publication each login settings change owes still has a handler, which
/// ends it publishing nothing.
/// Bug prevented: an embedding application forced to build mail and a
/// federation site it does not have, or a settings change leaving work owed
/// forever on a host without a site.
#[tokio::test]
async fn a_host_without_mail_or_site_owes_neither() {
    use sid_core::models::*;
    select_tls();
    let storage: Arc<dyn StorageBackend> = storage().await;
    let mut bare = parts(storage, false);
    bare.mail = None;
    bare.site_admissions = None;
    let work = CeWork::assemble(bare).unwrap();
    let owed = kinds(&work);
    assert!(!owed.contains(sid_authn::otp::OTP_EMAIL_KIND));
    assert!(owed.contains(SITE_ADMISSION_PUBLICATION_KIND));

    let publications = work
        .handlers
        .iter()
        .find(|h| h.kind().as_str() == SITE_ADMISSION_PUBLICATION_KIND)
        .unwrap();
    let settings_change = AdmissionPublication::Settings(7).work();
    let claimed = ClaimedWork {
        id: settings_change.id,
        kind: settings_change.kind,
        payload: settings_change.payload,
        attempt: 1,
        max_attempts: 1,
        generation: 1,
        expires_at: None,
        created_at: jiff::Timestamp::now(),
        due_at: jiff::Timestamp::now(),
    };
    assert!(matches!(
        publications.handle(&claimed).await,
        sid_authn::work_runner::WorkOutcome::Done(_)
    ));
}

/// The maintenance is the CE maintenance with the purge of ended
/// authentication mail.
#[tokio::test]
async fn the_maintenance_purges_ended_mail() {
    select_tls();
    let work = CeWork::assemble(parts(storage().await, false)).unwrap();
    let names = work.maintenance.job_names();
    assert_eq!(names.last(), Some(&"authentication_mail_purge"));
    assert!(names.contains(&"principal_expiry"));
}

/// Ended records past their retention leave as soon as an installation
/// starts, not one interval later.
/// Bug prevented: a hosted site is released after ten idle minutes, so a
/// purge first due an hour after the start never ran for a site nobody uses
/// that long, and its relayed facts and sent mails stayed for good.
#[tokio::test]
async fn ended_records_leave_when_the_schedule_starts() {
    use sid_core::models::*;
    select_tls();
    let storage: Arc<dyn StorageBackend> = storage().await;
    let long_ago = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30);
    let mut ended = Vec::new();
    for kind in [event::EVENT_RELAY_KIND, sid_authn::otp::OTP_EMAIL_KIND] {
        let record = WorkRecord {
            id: WorkId::new(),
            kind: WorkKind::new(kind).unwrap(),
            state: WorkState::Completed,
            attempts: 1,
            max_attempts: 1,
            generation: 1,
            last_error: None,
            ambiguous: false,
            result: None,
            not_before: long_ago,
            expires_at: None,
            created_at: long_ago,
            updated_at: long_ago,
        };
        ended.push(record.id);
        let payload = Vec::new();
        assert!(
            storage
                .import_work(&WorkSnapshot { record, payload })
                .await
                .unwrap()
        );
    }

    let work = CeWork::assemble(parts(storage.clone(), false)).unwrap();
    let (drain, stop) = tokio::sync::watch::channel(false);
    let jobs = work.maintenance.spawn(storage.clone(), &stop);
    let left = tokio::time::timeout(Duration::from_secs(10), async {
        for id in ended {
            while storage.get_work(id).await.unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    })
    .await;
    drain.send(true).unwrap();
    for job in jobs {
        job.await.unwrap();
    }
    assert!(left.is_ok(), "ended records stayed after the start");
}
