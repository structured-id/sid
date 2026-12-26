use tonic::Status;

use super::*;
use crate::peer::tests::{Installation, nobody, stated};

fn at(origin: &str) -> PlatformAdmissions {
    PlatformAdmissions::at(url::Url::parse(origin).unwrap(), &Peers::default())
}

// The statement goes to the platform as signed, at the service's own path.
#[tokio::test]
async fn a_statement_is_published_to_the_platform() {
    let served = Installation::answering(|_| Ok(())).await;
    assert_eq!(
        at(&served.origin).publish(b"the statement").await.unwrap(),
        Published::Held
    );
    let call = served.only_call();
    assert!(
        call.path
            .ends_with(".SiteAdmissionService/PublishSiteAdmission"),
        "{}",
        call.path
    );
    assert_eq!(
        call.message::<PublishSiteAdmissionRequest>().statement,
        b"the statement"
    );
}

// The platform's answers read as the publication needs them: a newer
// revision or other conditions at this revision already standing (not taken,
// nothing to retry), a platform that is away or does not serve the method
// yet (ask again), and a refusal of the statement itself (final).
// Bug prevented: a superseded statement retried for two weeks, a revision
// conflict lost as a generic refusal so the site never learns its settings
// were not taken, or an unreachable platform read as a final refusal.
#[tokio::test]
async fn answers_read_as_the_publication_needs_them() {
    let answered = |status: Status| async move {
        let served = Installation::answering(move |_| Err::<(), _>(status.clone())).await;
        at(&served.origin).publish(b"statement").await
    };
    assert_eq!(
        answered(stated(ErrorReason::SiteAdmissionSuperseded))
            .await
            .unwrap(),
        Published::Superseded
    );
    assert_eq!(
        answered(stated(ErrorReason::SiteAdmissionRevisionConflict))
            .await
            .unwrap(),
        Published::RevisionConflict
    );
    let refused = ErrorReason::SiteAdmissionNotAuthentic;
    assert!(matches!(
        answered(stated(refused)).await,
        Err(PublishError::Refused(why)) if why == refused.as_str()
    ));
    for away in [
        Status::unavailable("away"),
        Status::resource_exhausted("busy"),
        Status::unimplemented("not served"),
        Status::permission_denied("a gateway"),
    ] {
        let read = answered(away.clone()).await;
        assert!(
            matches!(read, Err(PublishError::Unavailable(_))),
            "{away:?}: {read:?}"
        );
    }
    assert!(matches!(
        at(&nobody().await).publish(b"statement").await,
        Err(PublishError::Unavailable(_))
    ));
}
