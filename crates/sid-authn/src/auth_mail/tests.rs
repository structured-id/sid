// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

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
        };
        assert_eq!(got, expected);
    }
}
