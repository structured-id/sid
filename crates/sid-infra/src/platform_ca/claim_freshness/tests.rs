use reqwest::StatusCode;

use super::*;

// Each answer reads as the issuer gave it, a fact that was not disclosed
// staying absent rather than false. Bug prevented: a value reported stale
// because the issuer said nothing of it.
#[test]
fn an_answer_reads_as_given() {
    let message = answer_message().unwrap();
    let ok = |body: serde_json::Value| {
        answer(&message, StatusCode::OK, body.to_string().as_bytes()).unwrap()
    };
    assert_eq!(
        ok(serde_json::json!({ "facts": { "claims": [
            { "name": "email", "valueCurrent": true, "confirmationCurrent": false },
            { "name": "given_name", "valueCurrent": false },
        ] } })),
        FreshnessAnswer::Facts(vec![
            ClaimFact {
                name: "email".into(),
                value_current: Some(true),
                confirmation_current: Some(false),
            },
            ClaimFact {
                name: "given_name".into(),
                value_current: Some(false),
                confirmation_current: None,
            },
        ])
    );
    assert_eq!(
        ok(serde_json::json!({ "notTheApprovedCopy": {} })),
        FreshnessAnswer::NotTheApprovedCopy
    );
    assert_eq!(
        ok(serde_json::json!({ "signed": {
            "statement": STANDARD.encode(b"jws"),
            "signer": [STANDARD.encode(b"leaf"), STANDARD.encode(b"above")],
        } })),
        FreshnessAnswer::Signed(SignedFreshness {
            statement: b"jws".to_vec(),
            signer: vec![b"leaf".to_vec(), b"above".to_vec()],
            source_site: vec![],
        })
    );
}

// What an issuer sends is what the asking installation reads, each kind of
// answer and each absent fact included. Bug prevented: the two sides mapping
// a fact differently, so a withdrawn confirmation reads as a stale value.
#[test]
fn an_answer_sent_is_the_answer_read() {
    let message = answer_message().unwrap();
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
        ]),
        FreshnessAnswer::Facts(vec![]),
        FreshnessAnswer::NotTheApprovedCopy,
        FreshnessAnswer::Signed(SignedFreshness {
            statement: b"jws".to_vec(),
            signer: vec![b"leaf".to_vec()],
            source_site: vec![b"site".to_vec()],
        }),
    ] {
        let wire = prost_reflect::DynamicMessage::decode(
            message.clone(),
            response(sent.clone()).encode_to_vec().as_slice(),
        )
        .unwrap();
        let body = serde_json::to_vec(&wire).unwrap();
        assert_eq!(answer(&message, StatusCode::OK, &body).unwrap(), sent);
    }
}

// A success that states no answer, and an issuer that is away, leave the
// freshness unknown; a refusal is final and names its reason. Bug prevented:
// an empty answer read as "nothing is stale", or a withdrawn client asking
// again forever.
#[test]
fn no_answer_is_never_an_answer() {
    let message = answer_message().unwrap();
    for (status, body) in [
        (StatusCode::OK, "{}"),
        (StatusCode::OK, "<html></html>"),
        (StatusCode::SERVICE_UNAVAILABLE, ""),
        (StatusCode::NOT_FOUND, ""),
        (StatusCode::TOO_MANY_REQUESTS, ""),
    ] {
        assert!(
            matches!(
                answer(&message, status, body.as_bytes()),
                Err(FreshnessCheckError::Unavailable(_))
            ),
            "{status} {body}"
        );
    }
    let refusal = serde_json::json!({
        "code": 7,
        "message": "refused",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "CLAIM_FRESHNESS_NOT_PERMITTED",
            "domain": "sid.example.com",
        }],
    });
    assert!(matches!(
        answer(&message, StatusCode::FORBIDDEN, refusal.to_string().as_bytes()),
        Err(FreshnessCheckError::Refused(why)) if why.contains("CLAIM_FRESHNESS_NOT_PERMITTED")
    ));
}

// The question goes to the addressed issuer's own path, only over https.
// Bug prevented: a shared host's other installation asked in its place.
#[test]
fn the_question_goes_below_the_issuer() {
    let at = |issuer: &str| below_issuer(&url::Url::parse(issuer).unwrap(), CHECK_PATH);
    assert_eq!(
        at("https://sid.example.com/i/0123").unwrap().as_str(),
        "https://sid.example.com/i/0123/federation/claim-freshness"
    );
    assert_eq!(
        at("https://sid.example.com").unwrap().as_str(),
        "https://sid.example.com/federation/claim-freshness"
    );
    assert!(at("http://sid.example.com").is_err());
}
