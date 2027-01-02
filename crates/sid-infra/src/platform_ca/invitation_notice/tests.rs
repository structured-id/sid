use super::*;
use crate::grpc_error::ErrorReason;
use crate::peer::tests::{Installation, nobody, stated};
use sid_proto::sid::v1::federation::NotifyInvitationResponse;
use tonic::Status;

fn at(origin: &str) -> PlatformNotices {
    PlatformNotices::at(url::Url::parse(origin).unwrap(), &Peers::default())
}

// A notice goes to the platform exactly as signed, and its answer comes back
// unread. Bug prevented: a notice altered on the way, whose signature would
// then refuse every invitation.
#[tokio::test]
async fn the_platform_is_handed_the_notice_as_signed() {
    let served = Installation::answering(|_| Ok(NotifyInvitationResponse::default())).await;
    let receipt = at(&served.origin).notify(b"the notice").await.unwrap();
    assert!(receipt.is_empty());
    let call = served.only_call();
    assert!(
        call.path
            .ends_with(".InvitationNoticeService/NotifyInvitation"),
        "{}",
        call.path
    );
    assert_eq!(
        call.message::<NotifyInvitationRequest>().notice,
        b"the notice"
    );
}

// Only a refusal is final: a platform that is away, overloaded, in
// maintenance or not yet serving notices is asked again. Bug prevented: an
// invitation dropped because the platform was being updated, or a refused
// one sent for a day.
#[tokio::test]
async fn only_a_refusal_is_final() {
    let answered = |status: Status| async move {
        let served =
            Installation::answering(move |_| Err::<NotifyInvitationResponse, _>(status.clone()))
                .await;
        at(&served.origin).notify(b"notice").await
    };
    let refused = ErrorReason::InsufficientPermissions;
    assert!(matches!(
        answered(stated(refused)).await,
        Err(NoticeError::Refused(why)) if why == refused.as_str()
    ));
    for away in [
        Status::unavailable("away"),
        Status::resource_exhausted("busy"),
        stated(ErrorReason::ServiceMaintenance),
        Status::unimplemented("not served"),
    ] {
        let read = answered(away.clone()).await;
        assert!(
            matches!(read, Err(NoticeError::Unavailable(_))),
            "{away:?}: {read:?}"
        );
    }
    assert!(matches!(
        at(&nobody().await).notify(b"notice").await,
        Err(NoticeError::Unavailable(_))
    ));
}
