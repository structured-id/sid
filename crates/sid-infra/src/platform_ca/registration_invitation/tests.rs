use super::*;
use crate::peer::tests::{Installation, nobody, stated};

fn at(origin: &str) -> PlatformInvitations {
    PlatformInvitations::at(url::Url::parse(origin).unwrap(), &Peers::default())
}

fn end() -> jiff::Timestamp {
    "2030-01-02T03:04:05Z".parse().unwrap()
}

/// An answer with `link`, ending at [`end`].
fn answer(link: impl Into<String>) -> IssuedRegistrationInvitation {
    IssuedRegistrationInvitation {
        link: link.into(),
        expires_at: Some(sid_proto::time::to_proto(end())),
    }
}

// A request goes to the platform as signed and answers the issued link with
// its end.
#[tokio::test]
async fn the_platform_issues_the_invitation_asked_for() {
    // The platform's link is on the origin it was called at.
    let origin = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let served = Installation::answering({
        let origin = origin.clone();
        move |_| {
            Ok(answer(format!(
                "{}/register/continue?r=abc",
                origin.get().unwrap()
            )))
        }
    })
    .await;
    origin.set(served.origin.clone()).unwrap();
    let issued = at(&served.origin).issue(b"the request").await.unwrap();
    assert_eq!(
        issued.link.as_str(),
        format!("{}/register/continue?r=abc", served.origin)
    );
    assert_eq!(issued.expires_at, end());
    let call = served.only_call();
    assert!(
        call.path
            .ends_with(".RegistrationInvitationService/IssueRegistrationInvitation"),
        "{}",
        call.path
    );
    assert_eq!(
        call.message::<IssueRegistrationInvitationRequest>().request,
        b"the request"
    );
}

// The link is the platform's own address; one on another origin or over
// plain http is refused, and a success without a link or its end is not taken
// as one. Bug prevented: a site sending its visitor wherever an answer
// pointed, or giving out a link with no known end.
#[test]
fn only_the_platforms_own_link_is_taken() {
    let platform = url::Url::parse("https://sid.example.com").unwrap();
    let own = "https://sid.example.com/register/continue?r=abc";
    assert_eq!(
        issued(&platform, answer(own)).unwrap(),
        IssuedInvitation {
            link: url::Url::parse(own).unwrap(),
            expires_at: end(),
        }
    );
    for elsewhere in [
        "https://evil.example.com/register",
        "http://sid.example.com/register",
        "https://sid.example.com:8443/register",
    ] {
        assert!(
            matches!(
                issued(&platform, answer(elsewhere)),
                Err(InvitationError::Refused(_))
            ),
            "{elsewhere}"
        );
    }
    for incomplete in [
        answer(""),
        IssuedRegistrationInvitation {
            expires_at: None,
            ..answer(own)
        },
    ] {
        assert!(matches!(
            issued(&platform, incomplete),
            Err(InvitationError::Unavailable(_))
        ));
    }
}

// A platform that is away or overloaded may be asked again; a refusal, an
// exhausted allowance and an ended invitation are each final and told apart.
// Bug prevented: an organization without invitations left retried as if the
// platform were busy, or an overloaded platform reported as an allowance
// spent.
#[tokio::test]
async fn refusals_read_as_the_site_needs_them() {
    let answered = |status: Status| async move {
        let served = Installation::answering(move |_| {
            Err::<IssuedRegistrationInvitation, _>(status.clone())
        })
        .await;
        at(&served.origin).issue(b"request").await
    };
    let refused = ErrorReason::InsufficientPermissions;
    assert!(matches!(
        answered(stated(refused)).await,
        Err(InvitationError::Refused(why)) if why == refused.as_str()
    ));
    assert!(matches!(
        answered(stated(ErrorReason::QuotaExceeded)).await,
        Err(InvitationError::Exhausted)
    ));
    assert!(matches!(
        answered(stated(ErrorReason::InvalidState)).await,
        Err(InvitationError::Ended)
    ));
    for away in [
        Status::unavailable("away"),
        Status::resource_exhausted("busy"),
        stated(ErrorReason::RateLimitExceeded),
        stated(ErrorReason::ServiceMaintenance),
        Status::unimplemented("not served"),
    ] {
        let read = answered(away.clone()).await;
        assert!(
            matches!(read, Err(InvitationError::Unavailable(_))),
            "{away:?}: {read:?}"
        );
    }
    assert!(matches!(
        at(&nobody().await).issue(b"request").await,
        Err(InvitationError::Unavailable(_))
    ));
}
