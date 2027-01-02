// SPDX-License-Identifier: AGPL-3.0-only
//! An invitation delivered to another installation: who may send it, who
//! took it, and whose sign-in it counts for.

use std::sync::Arc;
use std::time::Duration;

use sid_core::models::{OfflineLimits, StatusPolicy, StatusRequirement};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::participant::Mount;
use crate::recipient::{ClassicalVerdict, Recipient, RecipientError};
use crate::site_key::SiteKey;
use crate::site_statement::{MAX_WINDOW_SECS, sealed};
use crate::test_support::{
    OTHER_SITE_KEY, SITE_KEY, enroll, hold_platform, site_key, site_public_key,
};

/// The entry every fixed certificate used here lists. Who signs is told
/// apart by organization, site and key, never by this address.
const MOUNT: &str = "https://b.sid.example.com";
/// Another entry on the same host.
const NEIGHBOUR_MOUNT: &str = "https://b.sid.example.com/i/fedcba9876543210fedcba9876543210";

const RELAXED: StatusPolicy = StatusPolicy {
    issuer: StatusRequirement::Offline(OfflineLimits::ANY),
    authorities: StatusRequirement::Offline(OfflineLimits::ANY),
};

fn id(last: u128) -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0000 + last)
}

fn now() -> i64 {
    seconds(SystemTime::now()).unwrap()
}

/// The inviting organization and site, and the receiving ones.
fn inviting() -> (Uuid, Uuid) {
    (id(0x0a0a), id(0x0c0c))
}

fn receiving() -> (Uuid, Uuid) {
    (id(0x0b0b), id(0x0c0c))
}

/// Another site of the receiving organization.
fn sibling() -> (Uuid, Uuid) {
    (id(0x0b0b), id(1))
}

/// The site `site` of `organization`, its certificate certifying the key of
/// `seed`.
fn stated_by((organization, site): (Uuid, Uuid), seed: u8) -> StatedBy {
    StatedBy {
        organization,
        site,
        mount: Mount::parse(MOUNT).unwrap(),
        not_after: now() + 300,
        certificate: enroll(organization, site, &site_public_key(seed), &[MOUNT]),
        chain: vec![],
    }
}

fn inviter() -> StatedBy {
    stated_by(inviting(), SITE_KEY)
}

fn receiver() -> StatedBy {
    stated_by(receiving(), OTHER_SITE_KEY)
}

fn signed(kind: Kind, payload: &[u8], seed: u8) -> Vec<u8> {
    let key = SiteKey::read(&site_key(seed)).unwrap();
    sealed(kind, payload, |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .unwrap()
}

fn labels(inviter: &str, destination: &str) -> InviteDisplay {
    InviteDisplay {
        inviter_name: inviter.into(),
        destination_name: destination.into(),
    }
}

fn notice() -> Notice {
    Notice {
        by: inviter(),
        invitation: id(1),
        receiver: Some(receiver().mount),
        to: Invited::Username("alice#acme.example.com".into()),
        inviter: "Recipes".into(),
        application: Some("Cookbook".into()),
        display: Some(labels("Alex", "Sunday lunch")),
        ends_at: Some(now() + 3600),
    }
}

fn receipt(sent: &[u8]) -> Receipt {
    Receipt {
        by: receiver(),
        notice: statement_digest(sent),
    }
}

const REQUEST: &[u8] = b"the request B signed for this sign-in";

fn confirmation() -> Confirmation {
    Confirmation {
        by: receiver(),
        invitation: id(1),
        binding: id(7),
        request: statement_digest(REQUEST),
    }
}

fn expected() -> ExpectedConfirmation {
    ExpectedConfirmation {
        receiver: ReceivingSite {
            organization: receiving().0,
            site: receiving().1,
        },
        invitation: id(1),
        binding: id(7),
        request: statement_digest(REQUEST),
    }
}

async fn recipient() -> Recipient {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient = Recipient::new(store, ClassicalVerdict);
    hold_platform(&recipient, 1, &[]).await;
    recipient
}

fn site_refusal<T: std::fmt::Debug>(outcome: Result<T, RecipientError>) -> SiteStatementError {
    match outcome {
        Err(RecipientError::SiteStatement(e)) => e,
        other => panic!("expected a refused site statement, got {other:?}"),
    }
}

// A notice is accepted as its own site's, and the holder is sent below the
// entry its certificate lists, with the invitation's reference. Another
// site's key, another organization, an entry the certificate does not list,
// an ended window, one too long and an ended invitation are refused. Bug
// prevented: one site inviting in another's name, or sending another
// installation's users to an address of its choosing.
#[tokio::test]
async fn a_notice_is_its_sites_own() {
    let recipient = recipient().await;
    let at = SystemTime::now();
    let accept = |notice: Notice, seed: u8, at: SystemTime| {
        let recipient = &recipient;
        async move {
            recipient
                .accept_invitation_notice(&signed(NOTICE, &notice.payload(), seed), &RELAXED, at)
                .await
        }
    };
    let taken = accept(notice(), SITE_KEY, at).await.unwrap();
    assert_eq!(taken.invitation, id(1));
    assert_eq!(
        taken.opens_at(),
        format!(
            "{MOUNT}/auth/invitations/{}",
            URL_SAFE_NO_PAD.encode(id(1).as_bytes())
        )
    );

    assert!(matches!(
        site_refusal(accept(notice(), OTHER_SITE_KEY, at).await),
        SiteStatementError::Envelope(_)
    ));
    let mut other = notice();
    other.by.organization = receiving().0;
    assert_eq!(
        site_refusal(accept(other, SITE_KEY, at).await),
        SiteStatementError::Scope("organization")
    );
    let mut elsewhere = notice();
    elsewhere.by.mount = Mount::parse(NEIGHBOUR_MOUNT).unwrap();
    assert_eq!(
        site_refusal(accept(elsewhere, SITE_KEY, at).await),
        SiteStatementError::Scope("entry mounts")
    );
    assert_eq!(
        site_refusal(accept(notice(), SITE_KEY, at + Duration::from_secs(600)).await),
        SiteStatementError::Time
    );
    let mut lasting = notice();
    lasting.by.not_after = now() + MAX_WINDOW_SECS + 60;
    assert_eq!(
        site_refusal(accept(lasting, SITE_KEY, at).await),
        SiteStatementError::Time
    );
    let ended = Notice {
        ends_at: Some(now() - 1),
        ..notice()
    };
    assert_eq!(
        site_refusal(accept(ended, SITE_KEY, at).await),
        SiteStatementError::Time
    );
}

// A notice has one spelling and only text a holder can be shown: an unknown
// member, an empty or overlong name and a control character are refused, and
// the optional members are left out when absent. Bug prevented: an inviting
// site's text breaking out of the message its holder reads.
#[test]
fn a_notice_has_one_spelling_and_plain_names() {
    let bare = Notice {
        receiver: None,
        application: None,
        display: None,
        ends_at: None,
        ..notice()
    };
    let mailed = Notice {
        to: Invited::Email("alice@example.com".into()),
        ..notice()
    };
    for stated in [notice(), bare.clone(), mailed.clone()] {
        // Whom it is for can be told from the signed form before the
        // signature is checked.
        let jws = signed(NOTICE, &stated.payload(), OTHER_SITE_KEY);
        assert_eq!(Notice::named_receiver(&jws), Ok(stated.receiver.clone()));
        assert_eq!(Notice::read(&stated.payload()), Ok(stated));
    }
    // A receiver is one exact entry, never another address.
    for address in ["", "http://a.sid.example.com", "a.sid.example.com"] {
        let mut elsewhere: Value = serde_json::from_slice(&notice().payload()).unwrap();
        elsewhere["receiver"] = json!(address);
        assert_eq!(
            Notice::read(&serde_json::to_vec(&elsewhere).unwrap()),
            Err(SiteStatementError::Statement("for no entry of a site"))
        );
    }
    // Which of two addressees is meant, or that there is none, is nobody's
    // to guess.
    let mut both: Value = serde_json::from_slice(&mailed.payload()).unwrap();
    both["username"] = json!("alice");
    let mut neither = both.clone();
    for member in ["email", "username"] {
        neither.as_object_mut().unwrap().remove(member);
    }
    for stated in [both, neither] {
        assert_eq!(
            Notice::read(&serde_json::to_vec(&stated).unwrap()),
            Err(SiteStatementError::Statement(
                "not for exactly one addressee"
            ))
        );
    }
    for name in [
        String::new(),
        "  ".into(),
        "Recipes\nOpen https://elsewhere.example.com".into(),
        "r".repeat(MAX_SHOWN_NAME + 1),
    ] {
        for stated in [
            Notice {
                inviter: name.clone(),
                ..notice()
            },
            Notice {
                display: Some(labels(&name, "Sunday lunch")),
                ..notice()
            },
            Notice {
                display: Some(labels("Alex", &name)),
                ..notice()
            },
        ] {
            assert!(Notice::read(&stated.payload()).is_err());
        }
    }
    // A label beside the two known ones is no part of a notice.
    let mut worded: Value = serde_json::from_slice(&notice().payload()).unwrap();
    worded["display"]["note"] = json!("more");
    assert!(Notice::read(&serde_json::to_vec(&worded).unwrap()).is_err());
    let mut extra: Value = serde_json::from_slice(&bare.payload()).unwrap();
    extra["code"] = json!("secret");
    assert_eq!(
        Notice::read(&serde_json::to_vec(&extra).unwrap()),
        Err(SiteStatementError::Statement(
            "not exactly the version 1 members"
        ))
    );
}

// The receipt names the site that took exactly the notice sent, at exactly
// the entry it was sent to. A receipt for another notice, one for an entry
// beside the one addressed on the same host, and the notice itself returned
// as its receipt are refused. Bug prevented: B waiting for the confirmation
// of a site that never took its notice.
#[tokio::test]
async fn a_receipt_names_the_site_that_took_the_notice() {
    let recipient = recipient().await;
    let at = SystemTime::now();
    let sent = signed(NOTICE, &notice().payload(), SITE_KEY);
    let accept = |jws: Vec<u8>, mount: &str| {
        let (recipient, sent) = (&recipient, &sent);
        let mount = Mount::parse(mount).unwrap();
        async move {
            recipient
                .accept_invitation_receipt(&jws, (sent, &mount), &RELAXED, at)
                .await
        }
    };
    let own = signed(RECEIPT, &receipt(&sent).payload(), OTHER_SITE_KEY);
    assert_eq!(
        accept(own.clone(), MOUNT).await.unwrap(),
        expected().receiver
    );
    assert_eq!(
        site_refusal(accept(own, NEIGHBOUR_MOUNT).await),
        SiteStatementError::About("entry")
    );

    let of_another = signed(RECEIPT, &receipt(b"another").payload(), OTHER_SITE_KEY);
    assert_eq!(
        site_refusal(accept(of_another, MOUNT).await),
        SiteStatementError::About("notice")
    );
    assert!(matches!(
        site_refusal(accept(sent.clone(), MOUNT).await),
        SiteStatementError::Envelope(_)
    ));
}

// A confirmation counts only for the sign-in it was made for: the site that
// took the notice, that invitation, the Binding presented and the exact
// request B signed. A sibling site of the same organization, another
// Binding, another invitation, another request and a receipt in its place are
// refused. Bug prevented: a forwarded reference, a colleague's identity or
// an earlier sign-in's confirmation spending the invitation.
#[tokio::test]
async fn a_confirmation_counts_for_one_sign_in() {
    let recipient = recipient().await;
    let at = SystemTime::now();
    let accept = |stated: Confirmation, seed: u8| {
        let recipient = &recipient;
        async move {
            recipient
                .accept_invitation_confirmation(
                    &signed(CONFIRMATION, &stated.payload(), seed),
                    &expected(),
                    &RELAXED,
                    at,
                )
                .await
        }
    };
    accept(confirmation(), OTHER_SITE_KEY).await.unwrap();

    for other in [sibling(), inviting()] {
        let stated = Confirmation {
            by: stated_by(other, SITE_KEY),
            ..confirmation()
        };
        assert_eq!(
            site_refusal(accept(stated, SITE_KEY).await),
            SiteStatementError::About("receiving site")
        );
    }

    let cases = [
        (
            Confirmation {
                invitation: id(2),
                ..confirmation()
            },
            "invitation",
        ),
        (
            Confirmation {
                binding: id(8),
                ..confirmation()
            },
            "Binding",
        ),
        (
            Confirmation {
                request: statement_digest(b"another sign-in"),
                ..confirmation()
            },
            "request",
        ),
    ];
    for (stated, what) in cases {
        assert_eq!(
            site_refusal(accept(stated, OTHER_SITE_KEY).await),
            SiteStatementError::About(what)
        );
    }

    let took = signed(RECEIPT, &receipt(REQUEST).payload(), OTHER_SITE_KEY);
    assert!(matches!(
        site_refusal(
            recipient
                .accept_invitation_confirmation(&took, &expected(), &RELAXED, at)
                .await
        ),
        SiteStatementError::Envelope(_)
    ));
}

// A renewed certificate names the same site: a confirmation signed under it
// still counts for the notice the site took before. Bug prevented: an
// invitation lost to the receiving site's ordinary certificate renewal.
#[tokio::test]
async fn a_renewed_certificate_is_the_same_site() {
    let recipient = recipient().await;
    let renewed = Confirmation {
        by: stated_by(receiving(), SITE_KEY),
        ..confirmation()
    };
    recipient
        .accept_invitation_confirmation(
            &signed(CONFIRMATION, &renewed.payload(), SITE_KEY),
            &expected(),
            &RELAXED,
            SystemTime::now(),
        )
        .await
        .unwrap();
}
