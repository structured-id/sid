// SPDX-License-Identifier: AGPL-3.0-only
//! The site's requests for registration invitations: signed for one of its
//! entries with the site's key, one reference per visitor, and answered by
//! the platform every time.

use std::collections::VecDeque;
use std::sync::Mutex;

use sid_fed::admission::verify_site_signature;
use sid_fed::presentation::Envelope;
use sid_fed::registration_invitation::{INVITATION_TYP, Invitation, MAX_WINDOW_SECS};

use super::*;
use crate::enrollment::{Enrollment, EnrollmentError, Inviter};
use crate::test_support::operation;

type Answer = Result<IssuedInvitation, InvitationError>;

/// The platform: records what it is handed and gives its answers in order.
struct Platform {
    asked: Mutex<Vec<Vec<u8>>>,
    answers: Mutex<VecDeque<Answer>>,
}

impl Platform {
    fn answering(answers: impl IntoIterator<Item = Answer>) -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            answers: Mutex::new(answers.into_iter().collect()),
        }
    }

    /// Every request it was handed, as signed.
    fn asked(&self) -> Vec<Invitation> {
        self.asked.lock().unwrap().iter().map(|r| read(r)).collect()
    }
}

#[async_trait::async_trait]
impl InvitationTransport for Platform {
    async fn issue(&self, request: &[u8]) -> Answer {
        self.asked.lock().unwrap().push(request.to_vec());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("the platform is not asked more often than expected")
    }
}

/// An invitation whose link carries `reference`.
fn issued(reference: &str) -> IssuedInvitation {
    IssuedInvitation {
        link: url::Url::parse(&format!(
            "https://sid.example.com/register/continue?r={reference}"
        ))
        .unwrap(),
        expires_at: "2030-01-02T03:04:05Z".parse().unwrap(),
    }
}

/// The request `jws` as signed, its signature checked with its own
/// certificate.
fn read(jws: &[u8]) -> Invitation {
    let envelope = Envelope::parse_typed(jws, INVITATION_TYP).unwrap();
    let invitation = Invitation::read(&envelope.payload).unwrap();
    verify_site_signature(&envelope, &invitation.certificate).unwrap();
    invitation
}

/// An enrolled installation and an application's server inviting through it.
struct Inviting {
    installed: Installed,
    enrollment: Enrollment,
    machine: Inviter,
}

async fn inviting() -> Inviting {
    let installed = installed().await;
    let certificate = installed
        .certificate(
            installed.organization.into_uuid(),
            &[installed.mount.as_str()],
        )
        .await;
    installed
        .site
        .hold(&installed.admin, certificate, vec![])
        .await
        .unwrap();
    Inviting {
        enrollment: Enrollment::new(installed.storage.clone()),
        installed,
        machine: Inviter::Machine(sid_core::models::MachineUserId::generate()),
    }
}

impl Inviting {
    /// How many invitations the installation's audit log records.
    async fn audited(&self) -> usize {
        use sid_plugin::AuditLog as _;
        let log = &self.installed.audit;
        let mut invited = 0;
        for chain in log.list_chain_ids().await.unwrap() {
            let records = log.query(&chain, None, None).await.unwrap();
            invited += records
                .iter()
                .filter(|r| r.action == "invite.platform_registration")
                .count();
        }
        invited
    }

    /// `inviter` invites a visitor of `mount` under the operation `key`.
    async fn invite(
        &self,
        inviter: Inviter,
        platform: &Platform,
        key: &'static str,
        mount: &str,
    ) -> Result<sid_proto::sid::v1::admin::RegistrationInvitation, EnrollmentError> {
        self.enrollment
            .invite_to_register(
                inviter,
                operation(self.installed.storage.as_ref(), key).await,
                sid_proto::sid::v1::admin::InviteToRegisterRequest {
                    mount: mount.to_owned(),
                },
                &self.installed.site,
                Some(platform),
            )
            .await
    }
}

// An enrolled site asks for one of its entries: the request names its
// organization, site and entry, carries its certificate, is signed with its
// key, is short-lived, and carries the reference it was given. An entry the
// certificate does not list, and a site not yet enrolled, ask for nothing.
// Bug prevented: a request for another site's entry, a reference other than
// the one given, or a long-lived request kept as a standing grant.
#[tokio::test]
async fn a_site_signs_a_request_for_its_entry() {
    let i = installed().await;
    let mount = Mount::parse(&i.mount).unwrap();
    let request = uuid::Uuid::now_v7();
    assert!(matches!(
        i.site.invitation(&mount, request).await,
        Err(FederationSiteError::NotEnrolled)
    ));
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();

    let signed = read(&i.site.invitation(&mount, request).await.unwrap());
    assert_eq!(signed.organization, i.organization.into_uuid());
    assert_eq!(signed.site, site_id());
    assert_eq!(signed.mount, mount);
    assert_eq!(signed.certificate, certificate);
    assert_eq!(signed.request, request);
    assert!(signed.not_after - signed.not_before <= MAX_WINDOW_SECS);

    let elsewhere =
        Mount::parse("https://elsewhere.sid.example.com/i/0123456789abcdef0123456789abcdef")
            .unwrap();
    assert!(matches!(
        i.site.invitation(&elsewhere, request).await,
        Err(FederationSiteError::NotAnEntry(_))
    ));
}

// The platform is asked on every attempt of a command, under one reference,
// and its answer is returned with the link's end; another key is another
// reference. An administrator does not invite: only an application's own
// server does. Bug prevented: a repeated call inviting a second visitor, or a
// browser session asking for invitations.
#[tokio::test]
async fn a_retried_command_asks_for_the_same_invitation() {
    let i = inviting().await;
    let mount = i.installed.mount.clone();
    let platform = Platform::answering([Ok(issued("a")), Ok(issued("a")), Ok(issued("b"))]);

    let first = i
        .invite(i.machine, &platform, "invite-1", &mount)
        .await
        .unwrap();
    assert_eq!(first.link, issued("a").link.as_str());
    assert_eq!(
        first.expires_at,
        Some(sid_proto::time::to_proto(issued("a").expires_at))
    );
    let repeated = i
        .invite(i.machine, &platform, "invite-1", &mount)
        .await
        .unwrap();
    assert_eq!(first, repeated);
    i.invite(i.machine, &platform, "invite-2", &mount)
        .await
        .unwrap();
    let asked = platform.asked();
    assert_eq!(asked[0].request, asked[1].request, "one command");
    assert_ne!(asked[0].request, asked[2].request, "another command");

    let admin = Inviter::administrator(&i.installed.admin).unwrap();
    assert!(matches!(
        i.invite(admin, &platform, "invite-3", &mount).await,
        Err(EnrollmentError::Caller(_))
    ));
    assert_eq!(platform.asked().len(), 3, "an administrator asked nothing");
    assert_eq!(i.audited().await, 2, "each command is audited once");
}

// The invitation of a completed command was used, expired or withdrawn at
// the platform: the retry reports what the platform says now, never the link
// answered before. Bug prevented: a recorded answer handing the visitor a
// link that no longer opens a registration.
#[tokio::test]
async fn a_retry_never_answers_a_link_that_ended() {
    let i = inviting().await;
    let mount = i.installed.mount.clone();
    let platform = Platform::answering([
        Ok(issued("a")),
        Err(InvitationError::Ended),
        Err(InvitationError::Refused("not permitted".into())),
        Err(InvitationError::Unavailable("away".into())),
    ]);
    i.invite(i.machine, &platform, "invite-1", &mount)
        .await
        .unwrap();
    let retry = || i.invite(i.machine, &platform, "invite-1", &mount);
    assert!(matches!(
        retry().await,
        Err(EnrollmentError::Site(FederationSiteError::Invitation(
            InvitationError::Ended
        )))
    ));
    assert!(matches!(
        retry().await,
        Err(EnrollmentError::Site(FederationSiteError::Invitation(
            InvitationError::Refused(_)
        )))
    ));
    assert!(matches!(
        retry().await,
        Err(EnrollmentError::Site(FederationSiteError::Invitation(
            InvitationError::Unavailable(_)
        )))
    ));
}

// The platform issued the invitation but its answer was lost before the
// command was recorded. The retry under the same key asks under the same
// reference and answers the link; the same key with another entry conflicts
// before anything is asked. Bug prevented: a second invitation, for another
// entry, under a key whose first one the platform already issued.
#[tokio::test]
async fn a_lost_answer_is_retried_as_the_same_invitation() {
    let i = inviting().await;
    let mount = i.installed.mount.clone();
    let platform = Platform::answering([
        Err(InvitationError::Unavailable("the answer was lost".into())),
        Ok(issued("a")),
    ]);
    i.invite(i.machine, &platform, "lost-answer", &mount)
        .await
        .expect_err("the answer was lost");

    // The command is not recorded yet: the conflict comes from the binding.
    let other = i
        .invite(
            i.machine,
            &platform,
            "lost-answer",
            "https://other.sid.example.com/i/0123456789abcdef0123456789abcdef",
        )
        .await
        .expect_err("another entry under the same key");
    assert!(
        matches!(
            other,
            EnrollmentError::Operation(sid_authn::operation::OperationError::KeyConflict)
        ),
        "{other:?}"
    );
    assert_eq!(platform.asked().len(), 1, "nothing asked for the conflict");

    let answered = i
        .invite(i.machine, &platform, "lost-answer", &mount)
        .await
        .unwrap();
    assert_eq!(answered.link, issued("a").link.as_str());
    let asked = platform.asked();
    assert_eq!(asked[0].request, asked[1].request, "the same invitation");
}

// Only a platform that did not decide is worth asking again: a refusal, an
// exhausted allowance and an ended invitation are decisions. Bug prevented:
// an application retrying a refused organization's invitation forever.
#[tokio::test]
async fn only_an_absent_platform_is_undecided() {
    let i = inviting().await;
    let mount = Mount::parse(&i.installed.mount).unwrap();
    for (answer, undecided) in [
        (InvitationError::Unavailable("away".into()), true),
        (InvitationError::Refused("not permitted".into()), false),
        (InvitationError::Exhausted, false),
        (InvitationError::Ended, false),
    ] {
        let named = answer.to_string();
        let platform = Platform::answering([Err(answer)]);
        let refused = i
            .installed
            .site
            .invite(&platform, &mount, uuid::Uuid::now_v7())
            .await
            .unwrap_err();
        assert_eq!(refused.undecided(), undecided, "{named}");
    }
}
