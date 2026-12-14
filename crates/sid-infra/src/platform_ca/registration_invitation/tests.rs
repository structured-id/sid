use super::*;

fn platform() -> url::Url {
    url::Url::parse("https://sid.example.com").unwrap()
}

fn admitted(address: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "continueAt": address })).unwrap()
}

// An admission answers the platform's own address to send the visitor to;
// an address on another origin or over plain http is refused, and a success
// without an address is not taken as one. Bug prevented: a site sending its
// visitor wherever an answer pointed.
#[test]
fn an_admission_answers_only_the_platforms_address() {
    use reqwest::StatusCode;
    assert_eq!(
        answer(
            &platform(),
            StatusCode::OK,
            &admitted("https://sid.example.com/register/continue?r=abc")
        )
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
                answer(&platform(), StatusCode::OK, &admitted(elsewhere)),
                Err(InvitationError::Refused(_))
            ),
            "{elsewhere}"
        );
    }
    assert!(matches!(
        answer(&platform(), StatusCode::OK, b"{}"),
        Err(InvitationError::Unavailable(_))
    ));
}

// A platform that is away may be asked again; a refusal of the invitation
// is final and names its reason. Bug prevented: a refused organization's
// invitation retried as if the platform were down.
#[test]
fn refusals_read_as_the_site_needs_them() {
    use reqwest::StatusCode;
    for away in [
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::BAD_GATEWAY,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::NOT_FOUND,
    ] {
        assert!(
            matches!(
                answer(&platform(), away, b""),
                Err(InvitationError::Unavailable(_))
            ),
            "{away}"
        );
    }
    let refusal = serde_json::to_vec(&serde_json::json!({
        "code": 7,
        "message": "refused",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "PERMISSION_DENIED",
            "domain": "sid.example.com",
        }],
    }))
    .unwrap();
    assert!(matches!(
        answer(&platform(), StatusCode::FORBIDDEN, &refusal),
        Err(InvitationError::Refused(why)) if why.contains("PERMISSION_DENIED")
    ));
}

// The endpoint is the platform's public API route, only over https.
#[test]
fn the_endpoint_is_under_the_platforms_api() {
    assert_eq!(
        endpoint_of(&platform()).unwrap().as_str(),
        "https://sid.example.com/api/v1/federation/registration-invitations"
    );
    assert!(endpoint_of(&url::Url::parse("http://sid.example.com").unwrap()).is_err());
}
