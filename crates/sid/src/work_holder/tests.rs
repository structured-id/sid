use std::sync::Mutex;

use super::*;
use crate::test_support::storage;
use sid_authn::work_runner::WorkOutcome;
use sid_core::models::AuditEntry;

const ISSUER: &str = "https://sid.example.com/i/central";

/// Records each report it takes and answers with `answer`.
struct Recording {
    taken: Mutex<Vec<(ProfileId, Vec<FederatedSubject>)>>,
    answer: fn() -> Result<(), ReportError>,
}

impl Recording {
    fn answering(answer: fn() -> Result<(), ReportError>) -> Arc<Self> {
        Arc::new(Self {
            taken: Mutex::new(Vec::new()),
            answer,
        })
    }
}

#[async_trait::async_trait]
impl WorkHolderReporter for Recording {
    async fn report(
        &self,
        holder: ProfileId,
        federated: &[FederatedSubject],
    ) -> Result<(), ReportError> {
        self.taken
            .lock()
            .unwrap()
            .push((holder, federated.to_vec()));
        (self.answer)()
    }
}

/// The report owed for `holder` as a worker claims it.
fn claimed(holder: ProfileId) -> ClaimedWork {
    let work = report(holder);
    ClaimedWork {
        id: work.id,
        kind: work.kind,
        payload: work.payload,
        attempt: 1,
        max_attempts: work.max_attempts,
        generation: 1,
        expires_at: None,
        created_at: jiff::Timestamp::now(),
        due_at: jiff::Timestamp::now(),
    }
}

/// A holder the issuer signs in as `subject`, recorded as a federated
/// return records it.
async fn federated_holder(storage: &dyn StorageBackend, subject: uuid::Uuid) -> ProfileId {
    crate::federated_record::record_of(
        storage,
        ISSUER,
        subject,
        AuditEntry::system("test", "federated_record").into(),
    )
    .await
    .unwrap()
    .profile
    .id
}

/// The report hands the reporter the holder and the subject its issuer
/// signs it in as, read from the holder's own record. Bug prevented: the
/// platform told only a site-local account id it cannot resolve, so it
/// never learns which of its identities took the Work.
#[tokio::test]
async fn the_reporter_gets_the_holder_and_its_federated_subject() {
    let storage = storage().await;
    let subject = uuid::Uuid::now_v7();
    let holder = federated_holder(storage.as_ref(), subject).await;
    let reporter = Recording::answering(|| Ok(()));
    let reports = WorkHolderReports::new(storage, Some(reporter.clone()));

    let outcome = reports.handle(&claimed(holder)).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    assert_eq!(
        *reporter.taken.lock().unwrap(),
        vec![(
            holder,
            vec![FederatedSubject {
                issuer: ISSUER.into(),
                subject: subject.to_string(),
            }]
        )]
    );
}

/// A platform that did not answer is asked again; one that refused the
/// report for good is not. Bug prevented: a lost delivery ending the report
/// so the holder's association is never reconciled, or a refusal retried
/// hourly forever.
#[tokio::test]
async fn an_unavailable_platform_is_asked_again_a_refusal_ends_it() {
    let storage = storage().await;
    let holder = federated_holder(storage.as_ref(), uuid::Uuid::now_v7()).await;
    let away = WorkHolderReports::new(
        storage.clone(),
        Some(Recording::answering(|| {
            Err(ReportError::Unavailable("down".into()))
        })),
    );
    assert!(matches!(
        away.handle(&claimed(holder)).await,
        WorkOutcome::Retry(_)
    ));
    let refusing = WorkHolderReports::new(
        storage,
        Some(Recording::answering(|| {
            Err(ReportError::Refused("no such site".into()))
        })),
    );
    assert!(matches!(
        refusing.handle(&claimed(holder)).await,
        WorkOutcome::Permanent(_)
    ));
}

/// A host with no platform ends each owed report telling nobody. Bug
/// prevented: a self-hosted installation's Work step leaving work owed
/// forever.
#[tokio::test]
async fn without_a_platform_the_report_ends() {
    let storage = storage().await;
    let reports = WorkHolderReports::new(storage, None);
    assert!(matches!(
        reports.handle(&claimed(ProfileId::generate())).await,
        WorkOutcome::Done(_)
    ));
}

/// A report outlives any platform outage: its attempts are as many as the
/// store counts, so the hourly retries go on until the platform answers;
/// only a refusal ends it. Bug prevented: five attempts used up within the
/// first 21 minutes of an outage failed the report for good, and its fixed
/// identity kept a later step from owing it again, so the holder's
/// association was never reported.
#[test]
fn a_report_outlives_a_platform_outage() {
    assert_eq!(
        report(ProfileId::generate()).max_attempts,
        sid_core::models::event::EVENT_RELAY_ATTEMPTS
    );
}

/// Every report of an installation has one identity, whoever it names, so
/// the store keeps it once however often the step runs.
#[test]
fn the_report_is_one_per_installation() {
    assert_eq!(
        report(ProfileId::generate()).id,
        report(ProfileId::generate()).id
    );
}
