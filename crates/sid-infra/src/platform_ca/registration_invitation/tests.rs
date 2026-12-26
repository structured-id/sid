use sid_proto::sid::v1::federation::RegistrationInvitationAdmission;
use tonic::Status;

use super::*;
use crate::grpc_error::ErrorReason;
use crate::peer::tests::{Installation, nobody, stated};

fn at(origin: &str) -> PlatformInvitations {
    PlatformInvitations::at(url::Url::parse(origin).unwrap(), &Peers::default())
}

// An invitation goes to the platform as signed and answers where the
// visitor continues.
#[tokio::test]
async fn an_invitation_is_admitted_by_the_platform() {
    // The platform continues on the origin it was called at.
    let origin = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let served = Installation::answering({
        let origin = origin.clone();
        move |_| {
            Ok(RegistrationInvitationAdmission {
                continue_at: format!("{}/register/continue?r=abc", origin.get().unwrap()),
            })
        }
    })
    .await;
    origin.set(served.origin.clone()).unwrap();
    assert_eq!(
        at(&served.origin)
            .admit(b"the invitation")
            .await
            .unwrap()
            .as_str(),
        format!("{}/register/continue?r=abc", served.origin)
    );
    let call = served.only_call();
    assert!(
        call.path
            .ends_with(".RegistrationInvitationService/AdmitRegistrationInvitation"),
        "{}",
        call.path
    );
    assert_eq!(
        call.message::<AdmitRegistrationInvitationRequest>()
            .invitation,
        b"the invitation"
    );
}

// An admission answers the platform's own address to send the visitor to;
// an address on another origin or over plain http is refused, and a success
// without an address is not taken as one. Bug prevented: a site sending its
// visitor wherever an answer pointed.
#[test]
fn an_admission_answers_only_the_platforms_address() {
    let platform = url::Url::parse("https://sid.example.com").unwrap();
    assert_eq!(
        continuation(&platform, "https://sid.example.com/register/continue?r=abc")
            .unwrap()
            .as_str(),
        "https://sid.example.com/register/continue?r=abc"
    );
    for elsewhere in [
        "https://evil.example.com/register",
        "http://sid.example.com/register",
        "https://sid.example.com:8443/register",
    ] {
        assert!(
            matches!(
                continuation(&platform, elsewhere),
                Err(InvitationError::Refused(_))
            ),
            "{elsewhere}"
        );
    }
    assert!(matches!(
        continuation(&platform, ""),
        Err(InvitationError::Unavailable(_))
    ));
}

// A platform that is away may be asked again; a refusal of the invitation
// is final and names its reason. Bug prevented: a refused organization's
// invitation retried as if the platform were down.
#[tokio::test]
async fn refusals_read_as_the_site_needs_them() {
    let answered = |status: Status| async move {
        let served = Installation::answering(move |_| {
            Err::<RegistrationInvitationAdmission, _>(status.clone())
        })
        .await;
        at(&served.origin).admit(b"invitation").await
    };
    let refused = ErrorReason::InsufficientPermissions;
    assert!(matches!(
        answered(stated(refused)).await,
        Err(InvitationError::Refused(why)) if why == refused.as_str()
    ));
    for away in [
        Status::unavailable("away"),
        Status::resource_exhausted("busy"),
        Status::unimplemented("not served"),
    ] {
        let read = answered(away.clone()).await;
        assert!(
            matches!(read, Err(InvitationError::Unavailable(_))),
            "{away:?}: {read:?}"
        );
    }
    assert!(matches!(
        at(&nobody().await).admit(b"invitation").await,
        Err(InvitationError::Unavailable(_))
    ));
}
