// SPDX-License-Identifier: AGPL-3.0-only
//! Invitations for global usernames: signed by the installation's enrolled
//! site and handed to the platform, which alone knows the holder.

use std::collections::VecDeque;
use std::time::SystemTime;

use sid_core::models::{OfflineLimits, StatusPolicy, StatusRequirement};
use sid_fed::invitation_notice::Notice;
use sid_plugin::federated_sites::FederatedSites;
use sid_plugin::invitation_notice::{NoticeError, NoticeTransport};

use super::*;
use crate::federation_site::tests::{Installed, installed, site_id};

/// The platform: keeps what it is handed and gives its answers in order,
/// then takes every notice.
#[derive(Default)]
pub(super) struct Platform {
    taken: Mutex<Vec<Vec<u8>>>,
    pub(super) answers: Mutex<VecDeque<NoticeError>>,
}

#[async_trait]
impl NoticeTransport for Platform {
    async fn notify(&self, notice: &[u8]) -> Result<Vec<u8>, NoticeError> {
        self.taken.lock().unwrap().push(notice.to_vec());
        match self.answers.lock().unwrap().pop_front() {
            Some(refused) => Err(refused),
            None => Ok(Vec::new()),
        }
    }
}

/// An installation inviting through the platform and, when it looks them up,
/// the sites of other domains.
pub(super) struct Noticing {
    pub(super) site: Installed,
    pub(super) delivering: Delivering,
    notices: Arc<InvitationNotices>,
    pub(super) platform: Arc<Platform>,
    admin: ProfileId,
}

async fn noticing(member: bool) -> Noticing {
    noticing_through(member, None).await
}

pub(super) async fn noticing_through(
    member: bool,
    sites: Option<Arc<dyn FederatedSites>>,
) -> Noticing {
    let site = installed().await;
    if member {
        site.enrolled().await;
    }
    let delivering = delivering_over(site.storage.clone(), site.organization).await;
    let platform = Arc::new(Platform::default());
    let signing = crate::federation_site::FederationSite::new(
        site.storage.clone(),
        crate::test_support::keys(),
        site.recipient.clone(),
        site.organization,
    );
    let mut notices = InvitationNotices::new(Arc::new(signing), platform.clone());
    if let Some(sites) = sites {
        notices = notices.with_sites(sites);
    }
    let notices = Arc::new(notices);
    delivering.handler.notice_through(notices.clone());
    let admin = stored_profile(site.storage.as_ref(), "inviter").await;
    Noticing {
        site,
        delivering,
        notices,
        platform,
        admin,
    }
}

impl Noticing {
    pub(super) async fn invite(
        &self,
        username: &str,
        noticed: bool,
        key: &str,
    ) -> Result<v1::Invite, EnrollmentError> {
        let to = v1::invite_destination::To::FederatedUsername(username.into());
        self.invite_to(to, noticed, false, key).await
    }

    /// Invite `to` as an installation that notices invitations or not, with
    /// a mail provider of its own or without one.
    pub(super) async fn invite_to(
        &self,
        to: v1::invite_destination::To,
        noticed: bool,
        mail: bool,
        key: &str,
    ) -> Result<v1::Invite, EnrollmentError> {
        let d = &self.delivering;
        let operation = crate::test_support::operation(d.storage.as_ref(), key).await;
        let enrollment = Enrollment::new(d.storage.clone())
            .with_pages(action_pages(d.storage.clone()))
            .with_mail(keys(), provider(&d.storage, mail));
        if noticed {
            enrollment.notice_through(self.notices.clone());
        }
        let request = v1::CreateInviteRequest {
            application_id: Some(d.application.id.into()),
            destination: Some(v1::InviteDestination { to: Some(to) }),
            ..Default::default()
        };
        enrollment
            .create_invite(Inviter::Administrator(self.admin), operation, request)
            .await
    }

    /// The notices the platform took.
    pub(super) async fn taken(&self) -> Vec<Notice> {
        let taken = self.platform.taken.lock().unwrap().clone();
        self.read(taken).await
    }

    /// The signed notices `taken`, each verified as its receiver verifies it.
    pub(super) async fn read(&self, taken: Vec<Vec<u8>>) -> Vec<Notice> {
        let policy = StatusPolicy {
            issuer: StatusRequirement::Offline(OfflineLimits::ANY),
            authorities: StatusRequirement::Offline(OfflineLimits::ANY),
        };
        let mut read = Vec::new();
        for jws in taken {
            read.push(
                self.site
                    .recipient
                    .accept_invitation_notice(&jws, &policy, SystemTime::now())
                    .await
                    .unwrap(),
            );
        }
        read
    }
}

// The platform is handed a notice only this site could sign: the invitation
// by its reference, the name in its canonical spelling, and where it is
// opened; the platform is kept as who was told, the only one whose word of
// the holder counts later. The code is in neither the notice nor the answer,
// which names no receiver;
// a local account spelled alike is told nothing. Bug prevented: the code
// travelling through another installation, or a global name taken for a local
// one.
#[tokio::test]
async fn the_platform_is_told_of_an_invitation_for_a_global_name() {
    let n = noticing(true).await;
    let local = n.delivering.holder("kim").await;
    let created = n
        .invite("Kim", true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d31")
        .await
        .unwrap();
    assert!(!format!("{created:?}").to_lowercase().contains("kim"));
    let invite: InviteId = created.id.unwrap().try_into().unwrap();
    let [work] = &n.delivering.owed_deliveries().await[..] else {
        panic!("one delivery is owed");
    };
    let outcome = n.delivering.handler.handle(work).await;
    assert_eq!(outcome, WorkOutcome::Done(None));

    let [notice] = &n.taken().await[..] else {
        panic!("one notice is handed over");
    };
    assert_eq!(notice.invitation, invite.into_uuid());
    assert_eq!(notice.to, Invited::Username("kim".into()));
    assert_eq!(notice.receiver, None);
    assert_eq!(notice.by.site, site_id());
    assert_eq!(notice.by.mount.as_str(), n.site.mount);
    assert_eq!(notice.inviter, "b.sid.example.com");
    assert_eq!(notice.application.as_deref(), Some("Shop & Co"));
    let stored = n.site.storage.get_invite(invite).await.unwrap().unwrap();
    assert_eq!(
        stored.receiver,
        Some(sid_core::models::InviteReceiver::Platform)
    );
    assert_eq!(notice.ends_at, stored.expires_at.map(Timestamp::as_second));
    let payload = String::from_utf8(notice.payload()).unwrap();
    assert!(!payload.contains(&stored.code));
    assert!(n.delivering.listed(local).await.is_empty());
    assert!(n.delivering.sent().is_empty());
}

// A platform that is away is told again, of the same invitation, and only
// its refusal ends the delivery; an invitation revoked meanwhile is noticed
// to nobody. Bug prevented: an invitation lost to a platform update, or one
// shown to its holder after it was withdrawn.
#[tokio::test]
async fn a_notice_is_repeated_until_the_platform_decides() {
    let n = noticing(true).await;
    n.platform.answers.lock().unwrap().extend([
        NoticeError::Unavailable("away".into()),
        NoticeError::Refused("not permitted".into()),
    ]);
    let created = n
        .invite("kim", true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d32")
        .await
        .unwrap();
    let work = &n.delivering.owed_deliveries().await[0];
    let handler = &n.delivering.handler;
    assert!(matches!(handler.handle(work).await, WorkOutcome::Retry(_)));
    assert!(matches!(
        handler.handle(work).await,
        WorkOutcome::Permanent(_)
    ));
    let taken = n.taken().await;
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].invitation, taken[1].invitation);

    let invite: InviteId = created.id.unwrap().try_into().unwrap();
    n.site.storage.revoke_invite(invite, audit()).await.unwrap();
    assert!(matches!(
        handler.handle(work).await,
        WorkOutcome::Cancelled(_)
    ));
    assert_eq!(n.taken().await.len(), 2);
}

// An installation outside the federation, or built for no platform, refuses
// before an invitation exists, and so does one that looks up no other sites
// for a name of a domain, which the platform does not hold; what is no
// username is a wrong field. Bug prevented: an accepted invitation nobody would receive, or
// `kim#acme.corp` sent to the platform's own `kim`.
#[tokio::test]
async fn an_unreachable_authority_refuses_the_invitation() {
    let outside = noticing(false).await;
    let member = noticing(true).await;
    for (n, name, noticed, key) in [
        (
            &outside,
            "kim",
            true,
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d33",
        ),
        (
            &member,
            "kim",
            false,
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d34",
        ),
        (
            &member,
            "kim#acme.corp",
            true,
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d35",
        ),
    ] {
        let refused = n.invite(name, noticed, key).await.unwrap_err();
        assert!(
            matches!(refused, EnrollmentError::NotConfigured("federation")),
            "{name}, {noticed}: {refused:?}"
        );
    }
    for name in ["kim@example.com", "+380501234567", ""] {
        let refused = member
            .invite(name, true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d36")
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused,
                EnrollmentError::InvalidField {
                    field: "destination.federated_username",
                    ..
                }
            ),
            "{name}: {refused:?}"
        );
    }
    assert!(member.delivering.owed_deliveries().await.is_empty());
}
