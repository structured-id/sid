// SPDX-License-Identifier: AGPL-3.0-only
//! The site's registration invitations: signed for one of its entries with
//! the site's key, a fresh code each time, and handed to the platform.

use std::sync::Mutex;

use sid_fed::admission::verify_site_signature;
use sid_fed::presentation::Envelope;
use sid_fed::registration_invitation::{INVITATION_TYP, Invitation, MAX_WINDOW_SECS};

use super::*;

/// The platform: records what it is handed, answering `answer`.
struct Platform {
    admitted: Mutex<Vec<Vec<u8>>>,
    answer: fn() -> Result<url::Url, InvitationError>,
}

#[async_trait::async_trait]
impl InvitationTransport for Platform {
    async fn admit(&self, invitation: &[u8]) -> Result<url::Url, InvitationError> {
        self.admitted.lock().unwrap().push(invitation.to_vec());
        (self.answer)()
    }
}

/// The invitation `jws` as signed, its signature checked with its own
/// certificate.
fn read(jws: &[u8]) -> Invitation {
    let envelope = Envelope::parse_typed(jws, INVITATION_TYP).unwrap();
    let invitation = Invitation::read(&envelope.payload).unwrap();
    verify_site_signature(&envelope, &invitation.certificate).unwrap();
    invitation
}

// An enrolled site invites for one of its entries: the invitation names its
// organization, site and entry, carries its certificate, is signed with its
// key, is short-lived, and each one carries a fresh code. An entry the
// certificate does not list, and a site not yet enrolled, invite nobody.
// Bug prevented: an invitation for another site's entry, a code reused for
// two visitors, or a long-lived invitation kept as a standing grant.
#[tokio::test]
async fn a_site_signs_a_fresh_invitation_for_its_entry() {
    let i = installed().await;
    let mount = Mount::parse(&i.mount).unwrap();
    assert!(matches!(
        i.site.invitation(&mount).await,
        Err(FederationSiteError::NotEnrolled)
    ));
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();

    let first = read(&i.site.invitation(&mount).await.unwrap());
    let second = read(&i.site.invitation(&mount).await.unwrap());
    assert_eq!(first.organization, i.organization.into_uuid());
    assert_eq!(first.site, site_id());
    assert_eq!(first.mount, mount);
    assert_eq!(first.certificate, certificate);
    assert!(first.not_after - first.not_before <= MAX_WINDOW_SECS);
    assert_ne!(first.code, second.code, "a fresh code each time");

    let elsewhere =
        Mount::parse("https://elsewhere.sid.example.com/i/0123456789abcdef0123456789abcdef")
            .unwrap();
    assert!(matches!(
        i.site.invitation(&elsewhere).await,
        Err(FederationSiteError::NotAnEntry(_))
    ));
}

// Inviting hands the signed invitation to the platform and answers the
// address it named; an absent platform is retried, a refusal is final.
// Bug prevented: a refused organization's invitation retried as if the
// platform were away, or the visitor sent somewhere without the platform's
// admission.
#[tokio::test]
async fn inviting_hands_the_invitation_to_the_platform() {
    let i = installed().await;
    let mount = Mount::parse(&i.mount).unwrap();
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();

    let platform = Platform {
        admitted: Mutex::new(Vec::new()),
        answer: || Ok(url::Url::parse("https://sid.example.com/register/continue?r=x").unwrap()),
    };
    let address = i.site.invite(&platform, &mount).await.unwrap();
    assert_eq!(
        address.as_str(),
        "https://sid.example.com/register/continue?r=x"
    );
    let handed = platform.admitted.lock().unwrap().clone();
    assert_eq!(handed.len(), 1);
    assert_eq!(read(&handed[0]).mount, mount);

    let away = Platform {
        admitted: Mutex::new(Vec::new()),
        answer: || Err(InvitationError::Unavailable("away".into())),
    };
    assert!(i.site.invite(&away, &mount).await.unwrap_err().undecided());
    let refused = Platform {
        admitted: Mutex::new(Vec::new()),
        answer: || Err(InvitationError::Refused("not permitted".into())),
    };
    assert!(
        !i.site
            .invite(&refused, &mount)
            .await
            .unwrap_err()
            .undecided()
    );
}
