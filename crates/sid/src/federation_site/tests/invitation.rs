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
// key, is short-lived, and carries the code it was asked for. An entry the
// certificate does not list, and a site not yet enrolled, invite nobody.
// Bug prevented: an invitation for another site's entry, a code other than
// the one asked for, or a long-lived invitation kept as a standing grant.
#[tokio::test]
async fn a_site_signs_an_invitation_for_its_entry() {
    let i = installed().await;
    let mount = Mount::parse(&i.mount).unwrap();
    assert!(matches!(
        i.site.invitation(&mount, [1; 32]).await,
        Err(FederationSiteError::NotEnrolled)
    ));
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();

    let first = read(&i.site.invitation(&mount, [1; 32]).await.unwrap());
    assert_eq!(first.organization, i.organization.into_uuid());
    assert_eq!(first.site, site_id());
    assert_eq!(first.mount, mount);
    assert_eq!(first.certificate, certificate);
    assert_eq!(first.code, [1; 32]);
    assert!(first.not_after - first.not_before <= MAX_WINDOW_SECS);

    let elsewhere =
        Mount::parse("https://elsewhere.sid.example.com/i/0123456789abcdef0123456789abcdef")
            .unwrap();
    assert!(matches!(
        i.site.invitation(&elsewhere, [1; 32]).await,
        Err(FederationSiteError::NotAnEntry(_))
    ));
}

// The invite API invites through the site under its operation key: a retry
// with the same key hands over the same code and answers the recorded
// address without inviting anyone else; another key is another code. An
// administrator does not invite: only an application's own server does.
// Bug prevented: a lost reply making the application invite a second
// visitor, or a browser session signing invitations.
#[tokio::test]
async fn a_retried_invitation_invites_the_same_visitor() {
    use crate::enrollment::{Enrollment, EnrollmentError, Inviter};
    use crate::test_support::operation;
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let platform = Platform {
        admitted: Mutex::new(Vec::new()),
        answer: || Ok(url::Url::parse("https://sid.example.com/register/continue?r=x").unwrap()),
    };
    let enrollment = Enrollment::new(i.storage.clone());
    let machine = Inviter::Machine(sid_core::models::MachineUserId::generate());
    let request = sid_proto::sid::v1::admin::InviteToRegisterRequest {
        mount: i.mount.clone(),
    };
    let invite = |key: &'static str| {
        let request = request.clone();
        let enrollment = &enrollment;
        let site = &i.site;
        let platform = &platform;
        let storage = i.storage.clone();
        async move {
            enrollment
                .invite_to_register(
                    machine,
                    operation(storage.as_ref(), key).await,
                    request,
                    site,
                    Some(platform),
                )
                .await
        }
    };

    let first = invite("invite-1").await.unwrap();
    let repeated = invite("invite-1").await.unwrap();
    assert_eq!(first, repeated);
    assert_eq!(platform.admitted.lock().unwrap().len(), 1, "invited once");
    invite("invite-2").await.unwrap();
    let handed = platform.admitted.lock().unwrap().clone();
    assert_eq!(handed.len(), 2);
    assert_ne!(read(&handed[0]).code, read(&handed[1]).code);

    let admin = Inviter::administrator(&i.admin).unwrap();
    assert!(matches!(
        enrollment
            .invite_to_register(
                admin,
                operation(i.storage.as_ref(), "invite-3").await,
                request.clone(),
                &i.site,
                Some(&platform),
            )
            .await,
        Err(EnrollmentError::Caller(_))
    ));
}

/// A platform that admits every invitation, losing its first answer on the
/// way back.
struct LosingFirstAnswer {
    admitted: Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl InvitationTransport for LosingFirstAnswer {
    async fn admit(&self, invitation: &[u8]) -> Result<url::Url, InvitationError> {
        let mut admitted = self.admitted.lock().unwrap();
        admitted.push(invitation.to_vec());
        if admitted.len() == 1 {
            return Err(InvitationError::Unavailable("the answer was lost".into()));
        }
        Ok(url::Url::parse("https://sid.example.com/register/continue?r=x").unwrap())
    }
}

// The platform admitted the invitation but its answer was lost before the
// result was recorded. The retry under the same key hands over the same
// invitation (same code) and answers the address; the same key with another
// entry conflicts before anything is handed over. Bug prevented: a second
// invitation, for another entry, signed under a key whose first one the
// platform already admitted.
#[tokio::test]
async fn a_lost_answer_is_retried_as_the_same_invitation() {
    use crate::enrollment::{Enrollment, EnrollmentError, Inviter};
    use crate::test_support::operation;
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let platform = LosingFirstAnswer {
        admitted: Mutex::new(Vec::new()),
    };
    let enrollment = Enrollment::new(i.storage.clone());
    let machine = Inviter::Machine(sid_core::models::MachineUserId::generate());
    let invite = |mount: String| {
        let enrollment = &enrollment;
        let site = &i.site;
        let platform = &platform;
        let storage = i.storage.clone();
        async move {
            enrollment
                .invite_to_register(
                    machine,
                    operation(storage.as_ref(), "lost-answer").await,
                    sid_proto::sid::v1::admin::InviteToRegisterRequest { mount },
                    site,
                    Some(platform),
                )
                .await
        }
    };

    invite(i.mount.clone())
        .await
        .expect_err("the answer was lost");

    // No result is recorded yet: the conflict comes from the binding alone.
    let other = invite("https://other.sid.example.com/i/0123456789abcdef0123456789abcdef".into())
        .await
        .expect_err("another entry under the same key");
    assert!(
        matches!(
            other,
            EnrollmentError::Operation(sid_authn::operation::OperationError::KeyConflict)
        ),
        "{other:?}"
    );
    assert_eq!(
        platform.admitted.lock().unwrap().len(),
        1,
        "nothing handed over for the conflicting command"
    );

    let answered = invite(i.mount.clone()).await.unwrap();
    assert_eq!(
        answered.continue_at,
        "https://sid.example.com/register/continue?r=x"
    );
    let handed = platform.admitted.lock().unwrap().clone();
    assert_eq!(handed.len(), 2);
    assert_eq!(
        read(&handed[0]).code,
        read(&handed[1]).code,
        "the same invitation"
    );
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
    let address = i.site.invite(&platform, &mount, [2; 32]).await.unwrap();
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
    assert!(
        i.site
            .invite(&away, &mount, [2; 32])
            .await
            .unwrap_err()
            .undecided()
    );
    let refused = Platform {
        admitted: Mutex::new(Vec::new()),
        answer: || Err(InvitationError::Refused("not permitted".into())),
    };
    assert!(
        !i.site
            .invite(&refused, &mount, [2; 32])
            .await
            .unwrap_err()
            .undecided()
    );
}
