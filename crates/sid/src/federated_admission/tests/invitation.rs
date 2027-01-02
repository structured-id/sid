// SPDX-License-Identifier: AGPL-3.0-only
//! An entry for an invitation delivered elsewhere: whose word that this
//! holder is the one it was delivered to opens an invite-only installation.

use std::time::Duration;

use sid_core::enrollment::EnrollmentDenialReason;
use sid_core::models::{
    EnrollmentMode, Invite, InviteAddressee, InviteCreator, SecurityPolicy, generate_invite_code,
};
use sid_fed::invitation_notice::{CONFIRMATION, Confirmation};
use sid_fed::participant::Mount;
use sid_fed::site_key::SiteKey;
use sid_fed::site_statement::{StatedBy, sealed};
use sid_fed::test_support::{PARTICIPANT_SERIAL, SITE_KEY, enroll, site_key, site_public_key};

use super::*;
use crate::test_support::stored_profile;

/// The entry the fixtures' sites are certified at.
const MOUNT: &str = "https://b.sid.example.com";

/// The digest of the request signed for the entry.
const REQUEST: [u8; 32] = [3; 32];

/// The site of organization 0 that signs confirmations here.
fn confirming() -> InviteReceiver {
    InviteReceiver::Site {
        organization: org(0).into(),
        site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c),
    }
}

/// Another site of the same organization.
fn sibling() -> InviteReceiver {
    InviteReceiver::Site {
        organization: org(0).into(),
        site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0001),
    }
}

/// The confirmation [`confirming`] signs of `invitation` for `binding` and
/// `request`, as the entry's token hands it over.
fn stated(invitation: InviteId, binding: Uuid, request: [u8; 32]) -> InvitationConfirmation {
    let (organization, site) = confirming().columns();
    let not_after = SystemTime::now() + Duration::from_secs(300);
    let not_after = not_after.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let confirmation = Confirmation {
        by: StatedBy {
            organization,
            site,
            mount: Mount::parse(MOUNT).unwrap(),
            not_after: not_after.as_secs().try_into().unwrap(),
            certificate: enroll(organization, site, &site_public_key(SITE_KEY), &[MOUNT]),
            chain: vec![],
        },
        invitation: invitation.into_uuid(),
        binding,
        request,
    };
    let key = SiteKey::read(&site_key(SITE_KEY)).unwrap();
    let jws = sealed(CONFIRMATION, &confirmation.payload(), |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .unwrap();
    let claim = InvitationConfirmation::Site(jws).claim().unwrap();
    InvitationConfirmation::from_claim(&claim).unwrap()
}

/// An installation admitting Personal Profiles and organization 0's over a
/// connection to `source`, with one single-use invitation that `receiver`
/// was told of.
async fn inviting(
    source: Option<OrgId>,
    receiver: Option<InviteReceiver>,
) -> (Installed, InviteId) {
    let i = installed(ConnectionOwner::Administration, source).await;
    i.settings(true, true, &[org(0)]).await;
    i.status(org(0), 1, &[]).await;
    let admin = stored_profile(i.storage.as_ref(), "admin").await;
    let invite = Invite {
        id: InviteId::generate(),
        code: generate_invite_code(),
        created_by: InviteCreator::Profile(admin),
        created_by_name: "Admin".into(),
        metadata: Default::default(),
        max_uses: 1,
        use_count: 0,
        expires_at: None,
        active: true,
        page: None,
        receiver: None,
        display: None,
        addressee: Some(InviteAddressee::FederatedHolder),
        created_at: Timestamp::now(),
    };
    i.storage
        .create_invites(std::slice::from_ref(&invite), audit())
        .await
        .unwrap();
    if let Some(receiver) = receiver {
        i.storage
            .keep_invite_receiver(invite.id, receiver, audit())
            .await
            .unwrap();
    }
    i.enrolling(EnrollmentMode::InviteOnly).await;
    (i, invite.id)
}

impl Installed {
    async fn enrolling(&self, mode: EnrollmentMode) {
        let mut policy = SecurityPolicy::ce_default().enrollment;
        policy.mode = mode;
        self.storage
            .set_enrollment_policy(&policy, audit())
            .await
            .unwrap();
    }

    /// Enter as the holder of `issued` for the invitation `id`, whose
    /// confirmation is `confirmation`: the record, and the invitation the
    /// session then keeps.
    async fn enter_invited(
        &self,
        issued: &Issued,
        id: InviteId,
        confirmation: &InvitationConfirmation,
    ) -> Result<(Record, Option<InviteId>), Refused> {
        let presentation = self.present(issued);
        admit(
            self.storage.as_ref(),
            &self.recipient,
            self.issuer.recipient_org,
            &self.connection,
            issued.passport.binding_id,
            Pending {
                presentation: Some(&presentation),
                issuer_site: None,
                challenge: CHALLENGE,
                verifier_context: &self.connection.callback,
                claims: &[],
                condition: None,
                use_scope: None,
                registration_enabled: true,
                invitation: Some(ReturnedInvitation {
                    id,
                    confirmation,
                    request: REQUEST,
                }),
            },
            SystemTime::now(),
        )
        .await
        .map(|admitted| (admitted.record, admitted.invitation))
    }

    async fn uses(&self, invite: InviteId) -> u32 {
        let stored = self.storage.get_invite(invite).await.unwrap();
        stored.unwrap().use_count
    }
}

/// A Corporate Profile of organization 0 and a Personal one.
fn corporate_holder(i: &Installed) -> Issued {
    corporate(org(0).into(), binding(1), i.organization())
}

fn personal_holder(i: &Installed) -> Issued {
    personal(binding(1), i.organization())
}

// The authority an invitation's notice went to opens an invite-only
// installation to the holder it confirms, a Corporate Profile's site alike
// over the platform's connection and over its organization's own. The
// registration spends the one use, and a repeated return reaches the same
// account without another. Bug prevented: an invited holder turned away as
// uninvited, or a lost answer costing the invitation.
#[tokio::test]
async fn a_confirmed_holder_registers_by_the_invitation_once() {
    for (route, source, receiver) in [
        ("the platform's own user", None, InviteReceiver::Platform),
        ("a site through the platform", None, confirming()),
        ("a site directly", Some(org(0)), confirming()),
    ] {
        let (i, invite) = inviting(source, Some(receiver)).await;
        let (holder, confirmation) = match receiver {
            InviteReceiver::Platform => {
                (personal_holder(&i), InvitationConfirmation::Issuer(invite))
            }
            InviteReceiver::Site { .. } => {
                (corporate_holder(&i), stated(invite, binding(1), REQUEST))
            }
        };
        let first = i.enter_invited(&holder, invite, &confirmation).await;
        let (first, confirmed) = first.unwrap_or_else(|e| panic!("{route}: {e:?}"));
        assert!(first.created, "{route}");
        assert_eq!(confirmed, Some(invite), "{route}");
        assert_eq!(i.uses(invite).await, 1, "{route}");

        // An account that is there already may still accept the invitation.
        let (again, confirmed) = i
            .enter_invited(&holder, invite, &confirmation)
            .await
            .unwrap();
        assert!(!again.created, "{route}");
        assert_eq!(confirmed, Some(invite), "{route}");
        assert_eq!(again.profile.id, first.profile.id, "{route}");
        assert_eq!(i.uses(invite).await, 1, "{route}");
    }
}

// Any other word is no invitation: an invite-only installation refuses the
// entry as uninvited and creates nothing, while one open to everybody
// registers the same holder as it would anyone, the invitation unspent. Bug
// prevented: a confirmation made for another holder, sign-in, invitation or
// site, or given by somebody the notice never went to, used to get in.
#[tokio::test]
async fn nobody_elses_word_opens_the_invitation() {
    type Confirm = fn(InviteId) -> InvitationConfirmation;
    let platform: Confirm = InvitationConfirmation::Issuer;
    let site: Confirm = |invite| stated(invite, binding(1), REQUEST);
    let corporate: fn(&Installed) -> Issued = corporate_holder;
    let personal: fn(&Installed) -> Issued = personal_holder;
    let (at_platform, at_site) = (Some(InviteReceiver::Platform), Some(confirming()));
    let cases: [(&str, Option<OrgId>, Option<InviteReceiver>, _, Confirm); 10] = [
        ("another holder", None, at_site, corporate, |invite| {
            stated(invite, binding(2), REQUEST)
        }),
        ("another sign-in", None, at_site, corporate, |invite| {
            stated(invite, binding(1), [4; 32])
        }),
        ("another invitation", None, at_site, corporate, |_| {
            stated(InviteId::generate(), binding(1), REQUEST)
        }),
        (
            "another site of the organization",
            None,
            Some(sibling()),
            corporate,
            site,
        ),
        (
            "the platform for an organization's user",
            None,
            at_site,
            corporate,
            platform,
        ),
        (
            "a site for the platform's user",
            None,
            at_platform,
            personal,
            site,
        ),
        (
            "a site for a holder of another authority",
            None,
            at_site,
            personal,
            site,
        ),
        (
            "the platform about another invitation",
            None,
            at_platform,
            personal,
            |_| InvitationConfirmation::Issuer(InviteId::generate()),
        ),
        (
            "an issuer that is not the platform",
            Some(org(0)),
            at_platform,
            corporate,
            platform,
        ),
        ("nobody was told yet", None, None, personal, platform),
    ];
    for (whose, source, receiver, holder, confirm) in cases {
        let (i, invite) = inviting(source, receiver).await;
        let (holder, confirmation) = (holder(&i), confirm(invite));
        let refused = i.enter_invited(&holder, invite, &confirmation).await;
        assert!(
            matches!(
                refused,
                Err(Refused::NotEnrolled(RecordError::NotEnrolled(
                    EnrollmentDenialReason::InviteRequired
                )))
            ),
            "{whose}: {refused:?}"
        );
        assert_eq!(i.recorded(binding(1)).await, None, "{whose}");

        i.enrolling(EnrollmentMode::Open).await;
        let entered = i.enter_invited(&holder, invite, &confirmation).await;
        let (record, confirmed) = entered.unwrap();
        assert!(record.created, "{whose}");
        assert_eq!(confirmed, None, "{whose}");
        assert_eq!(i.uses(invite).await, 0, "{whose}");
    }
}

// A confirmation whose site's certificate the platform revoked counts for
// nothing, and one that cannot be checked now is no refusal: the entry may
// be retried. Bug prevented: a site put out of the federation still opening
// invitations, or an outage turning an invited holder away for good.
#[tokio::test]
async fn a_confirmation_is_held_to_its_sites_standing() {
    let (i, invite) = inviting(None, Some(confirming())).await;
    let confirmation = stated(invite, binding(1), REQUEST);
    let source = sid_fed::test_support::source_authority(org(0).into());
    let check = async |recipient: &Recipient| {
        confirmed_invite(
            i.storage.as_ref(),
            recipient,
            &i.connection,
            (binding(1), Some(source)),
            ReturnedInvitation {
                id: invite,
                confirmation: &confirmation,
                request: REQUEST,
            },
            &StatusPolicy::default(),
            SystemTime::now(),
        )
        .await
    };
    let holds = check(&i.recipient).await.unwrap();
    assert_eq!(holds, Some(PresentedInvite::ConfirmedHolder(invite)));

    hold_platform(&i.recipient, 2, &[PARTICIPANT_SERIAL]).await;
    assert_eq!(check(&i.recipient).await.unwrap(), None);

    let without_the_platform = Recipient::new(storage().await, ClassicalVerdict);
    let undecided = check(&without_the_platform).await;
    assert!(
        matches!(undecided, Err(Refused::Unavailable(_))),
        "{undecided:?}"
    );
}
