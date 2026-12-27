use tonic::Status;

use super::*;
use crate::peer::tests::{HANDLE, Installation, nobody};

async fn asked(issuer: &str) -> Result<FreshnessAnswer, FreshnessCheckError> {
    IssuerClaimFreshness::new(&Peers::default())
        .check(&url::Url::parse(issuer).unwrap(), b"the question")
        .await
}

// What an issuer sends is what the asking installation reads, each kind of
// answer and each absent fact included, and the signed question reaches the
// addressed issuer as asked. Bug prevented: the two sides mapping a fact
// differently, so a withdrawn confirmation reads as a stale value; or a
// shared host's other installation asked in its place.
#[tokio::test]
async fn an_answer_sent_is_the_answer_read() {
    for sent in [
        FreshnessAnswer::Facts(vec![
            ClaimFact {
                name: "email".into(),
                value_current: Some(true),
                confirmation_current: Some(false),
            },
            ClaimFact {
                name: "phone_number".into(),
                value_current: None,
                confirmation_current: Some(true),
            },
            ClaimFact {
                name: "given_name".into(),
                value_current: Some(false),
                confirmation_current: None,
            },
        ]),
        FreshnessAnswer::Facts(vec![]),
        FreshnessAnswer::NotTheApprovedCopy,
        FreshnessAnswer::Signed(SignedFreshness {
            statement: b"jws".to_vec(),
            signer: vec![b"leaf".to_vec(), b"above".to_vec()],
            source_site: vec![b"site".to_vec()],
        }),
    ] {
        let served = Installation::answering({
            let sent = sent.clone();
            move |_| Ok(response(sent.clone()))
        })
        .await;
        assert_eq!(asked(&served.issuer()).await.unwrap(), sent);
        let call = served.only_call();
        assert!(
            call.path.starts_with(&format!("/i/{HANDLE}/api/"))
                && call
                    .path
                    .ends_with(".ClaimFreshnessService/CheckClaimFreshness"),
            "{}",
            call.path
        );
        let question: CheckClaimFreshnessRequest = call.message();
        assert_eq!(question.issuer_handle, HANDLE);
        assert_eq!(question.request, b"the question");
    }
}

// A success that states no answer, and an issuer that is away, leave the
// freshness unknown; a refusal is final and names its reason. Bug prevented:
// an empty answer read as "nothing is stale", or a withdrawn client asking
// again forever.
#[tokio::test]
async fn no_answer_is_never_an_answer() {
    let empty = Installation::answering(|_| Ok(CheckClaimFreshnessResponse::default())).await;
    assert!(matches!(
        asked(&empty.issuer()).await,
        Err(FreshnessCheckError::Unavailable(_))
    ));
    let answered = |status: Status| async move {
        let served =
            Installation::answering(move |_| Err::<CheckClaimFreshnessResponse, _>(status.clone()))
                .await;
        asked(&served.issuer()).await
    };
    for away in [
        refusal(FreshnessRefused::Unavailable {
            what: "the source",
            cause: "down".into(),
        }),
        Status::not_found("no route"),
        Status::resource_exhausted("busy"),
    ] {
        let read = answered(away.clone()).await;
        assert!(
            matches!(read, Err(FreshnessCheckError::Unavailable(_))),
            "{away:?}: {read:?}"
        );
    }
    assert!(matches!(
        asked(&nobody().await).await,
        Err(FreshnessCheckError::Unavailable(_))
    ));
    let not_permitted = ErrorReason::ClaimFreshnessNotPermitted.as_str();
    assert!(matches!(
        answered(refusal(FreshnessRefused::NotPermitted)).await,
        Err(FreshnessCheckError::Refused(why)) if why == not_permitted
    ));
    // An address no question may go to is no outage.
    assert!(matches!(
        asked("http://sid.example.com").await,
        Err(FreshnessCheckError::Refused(_))
    ));
}
