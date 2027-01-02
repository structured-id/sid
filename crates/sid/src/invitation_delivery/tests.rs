// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::email_provider::MailSettings;
use crate::enrollment::{Enrollment, EnrollmentError, Inviter};
use crate::test_support::{action_pages, base_issuer, storage, stored_profile, web_client};
use jiff::Timestamp;
use sid_core::models::email_provider::{
    EmailProviderConfig, MailServer, SmtpAuthMethod, SmtpEncryption,
};
use sid_core::models::profile_email::{EmailLabel, ProfileEmailId};
use sid_core::models::{
    Application, ApplicationPages, AuditEntry, InviteCreator, MutationContext, OAuth2Client,
    PagePurpose, Principal, ProfileEmail, WorkId, generate_invite_code,
};
use sid_proto::sid::v1::admin as v1;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

mod noticed;
mod platform;
mod push;
mod site;

/// The mails sent (mailbox, application and link), and whether the provider
/// is down.
#[derive(Default)]
struct Sent(Mutex<Vec<(String, Option<String>, String)>>, AtomicBool);

#[async_trait]
impl InvitationMailer for Sent {
    async fn invite(&self, mail: &InvitationMail) -> Result<Option<String>, MailError> {
        if self.1.load(Ordering::Relaxed) {
            return Err(MailError::Unavailable("the provider is down".into()));
        }
        self.0.lock().unwrap().push((
            mail.mailbox.clone(),
            mail.application.clone(),
            mail.link.expose_secret().to_owned(),
        ));
        Ok(Some("message-1".into()))
    }

    async fn send(&self, _: &str, _: &RenderedMessage) -> Result<Option<String>, MailError> {
        unreachable!("this installation's own invitations are rendered by the mailer")
    }
}

fn keys() -> Arc<dyn KeyManager> {
    Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([0x5Au8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![0x01; 32], "key-v1")],
            Arc::new(sid_crypto::RustCryptoPrimitives::new()),
        )
        .unwrap(),
    )
}

fn audit() -> MutationContext {
    AuditEntry::system("test", "invitation_delivery").into()
}

/// An installation with an application serving an invitation page, one
/// invitation to it, and its delivery.
struct Delivering {
    storage: Arc<dyn StorageBackend>,
    application: Application,
    invite: Invite,
    sent: Arc<Sent>,
    handler: InvitationDelivery,
}

async fn delivering() -> Delivering {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let issuer = base_issuer(storage.as_ref()).await;
    delivering_over(storage, issuer.recipient_org).await
}

/// [`Delivering`] over the store of the installation of `organization`.
async fn delivering_over(
    storage: Arc<dyn StorageBackend>,
    organization: sid_core::models::OrgId,
) -> Delivering {
    storage.ensure_system_project(audit()).await.unwrap();
    let client = OAuth2Client {
        client_id: "shop".into(),
        org_id: Some(organization),
        ..web_client()
    };
    let now = Timestamp::now();
    let application = Application {
        id: client.application_id,
        project_id: client.project_id,
        name: "Shop & Co".into(),
        system: None,
        operated_by_organization: false,
        pages: Some(
            ApplicationPages::register(
                "https://shop.example.com",
                [(PagePurpose::Invitation, "/join".to_owned())],
                None,
            )
            .unwrap(),
        ),
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_application(&application, Some(&client), None, audit())
        .await
        .unwrap();
    let pages = action_pages(storage.clone());
    let admin = stored_profile(storage.as_ref(), "creator").await;
    let id = InviteId::generate();
    let invite = Invite {
        id,
        code: generate_invite_code(),
        created_by: InviteCreator::Profile(admin),
        created_by_name: "Admin".into(),
        metadata: Default::default(),
        max_uses: 1,
        use_count: 0,
        expires_at: Some(now + jiff::SignedDuration::from_hours(24)),
        active: true,
        page: pages.for_invite(Some(application.id)).await.unwrap(),
        receiver: None,
        display: None,
        addressee: Some(sid_core::models::InviteAddressee::Mailbox(
            crate::invited_mailbox::sealed(keys().as_ref(), id, "kim@example.com")
                .await
                .unwrap(),
        )),
        created_at: now,
    };
    storage
        .create_invites(std::slice::from_ref(&invite), audit())
        .await
        .unwrap();
    let sent = Arc::new(Sent::default());
    Delivering {
        handler: InvitationDelivery::new(storage.clone(), keys(), pages, sent.clone()),
        storage,
        application,
        invite,
        sent,
    }
}

impl Delivering {
    async fn owed(&self) -> ClaimedWork {
        // As creating the invitation resolves the mailbox.
        let holder = mailbox_holder(self.storage.as_ref(), "kim@example.com")
            .await
            .unwrap();
        let work = to_mailbox(keys().as_ref(), &self.invite, holder)
            .await
            .unwrap();
        assert_eq!(work.expires_at, self.invite.expires_at);
        claimed(work)
    }

    fn sent(&self) -> Vec<(String, Option<String>, String)> {
        self.sent.0.lock().unwrap().clone()
    }
}

fn claimed(work: NewWork) -> ClaimedWork {
    let now = Timestamp::now();
    ClaimedWork {
        id: WorkId::new(),
        kind: work.kind,
        payload: work.payload,
        attempt: 1,
        max_attempts: work.max_attempts,
        generation: 1,
        expires_at: work.expires_at,
        created_at: now,
        due_at: now,
    }
}

// The link of the invitation goes to the mailbox the inviter gave, naming
// the application, and the stored work shows the address to nobody. Bug
// prevented: a private address readable in the queue, its error or a dump.
#[tokio::test]
async fn an_invitation_is_mailed_and_its_address_kept_sealed() {
    let d = delivering().await;
    let work = d.owed().await;
    assert!(
        !String::from_utf8_lossy(&work.payload).contains("kim"),
        "the address is readable in the work"
    );
    assert_eq!(
        d.handler.handle(&work).await,
        WorkOutcome::Done(Some("message-1".into()))
    );
    let [(mailbox, application, link)] = d.sent().try_into().unwrap();
    assert_eq!(mailbox, "kim@example.com");
    assert_eq!(application.as_deref(), Some("Shop & Co"));
    // The mailed link is the invitation's own and proves nothing about its
    // reader: whoever it is forwarded to holds the same one.
    assert_eq!(
        link,
        format!("https://shop.example.com/join?invite={}", d.invite.code)
    );
    assert_eq!(Some(link), d.invite.link().map(String::from));
}

// An invitation revoked after it was created is not delivered, nor one whose
// page the application withdrew: the work ends without a mail. Bug prevented:
// a late attempt mailing a link that can no longer be used, or to a frontend
// the administrator removed.
#[tokio::test]
async fn an_ended_invitation_is_not_delivered() {
    let revoked = delivering().await;
    let work = revoked.owed().await;
    revoked
        .storage
        .revoke_invite(revoked.invite.id, audit())
        .await
        .unwrap();
    let outcome = revoked.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Cancelled(_)), "{outcome:?}");
    assert!(revoked.sent().is_empty());

    let withdrawn = delivering().await;
    let work = withdrawn.owed().await;
    let application = Application {
        pages: None,
        ..withdrawn.application.clone()
    };
    assert!(
        withdrawn
            .storage
            .update_application(&application, audit())
            .await
            .unwrap()
    );
    let outcome = withdrawn.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Cancelled(_)), "{outcome:?}");
    assert!(withdrawn.sent().is_empty());
}

// A destination belongs to its invitation: moved to another one it is
// refused and nothing is sent. Bug prevented: a changed row sending one
// user's invitation to another's mailbox.
#[tokio::test]
async fn a_destination_moved_to_another_invitation_is_refused() {
    let d = delivering().await;
    let mut other = d.invite.clone();
    other.id = InviteId::generate();
    let mut work = claimed(to_mailbox(keys().as_ref(), &other, None).await.unwrap());
    work.payload[..16].copy_from_slice(d.invite.id.as_uuid().as_bytes());
    let outcome = d.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
    assert!(d.sent().is_empty());
}

/// The mail settings of an installation with a provider, or without one.
fn provider(storage: &Arc<dyn StorageBackend>, configured: bool) -> MailSettings {
    let environment = configured.then(|| EmailProviderConfig {
        server: MailServer::Custom {
            host: "smtp.example.com".into(),
            port: 587,
            encryption: SmtpEncryption::Starttls,
        },
        from_address: "noreply@example.com".into(),
        from_display_name: "Example".into(),
        reply_to: String::new(),
        auth_type: SmtpAuthMethod::None,
        username: String::new(),
        password: secrecy::SecretBox::new(Box::new(String::new())),
        xoauth2: None,
    });
    MailSettings::new(storage.clone(), keys(), environment)
}

fn to_email(application: &Application, address: &str) -> v1::CreateInviteRequest {
    v1::CreateInviteRequest {
        application_id: Some(application.id.into()),
        destination: Some(v1::InviteDestination {
            to: Some(v1::invite_destination::To::Email(address.into())),
        }),
        ..Default::default()
    }
}

// Creating an invitation for a mailbox owes one delivery, whose mail reaches
// the address as it was written; the answer names no address, and the same
// command sent again owes no second mail. Bug prevented: a retry after a lost
// answer inviting the user twice, or the address coming back to the inviter's
// listing.
#[tokio::test]
async fn an_invitation_created_for_a_mailbox_is_owed_once() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    let inviter = Inviter::Administrator(admin);
    let enrollment = Enrollment::new(d.storage.clone())
        .with_pages(action_pages(d.storage.clone()))
        .with_mail(keys(), provider(&d.storage, true));
    let create = async || {
        let key = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d11";
        let operation = crate::test_support::operation(d.storage.as_ref(), key).await;
        let request = to_email(&d.application, "Kim+Shop@Example.com");
        enrollment.create_invite(inviter, operation, request).await
    };
    let created = create().await.unwrap();
    assert!(!format!("{created:?}").to_lowercase().contains("kim"));
    assert_eq!(create().await.unwrap(), created);

    let owed: Vec<_> = d
        .storage
        .export_work()
        .await
        .unwrap()
        .into_iter()
        .filter(|work| work.record.kind.as_str() == INVITE_DELIVERY_KIND)
        .collect();
    assert_eq!(owed.len(), 1);
    let invite: InviteId = created.id.unwrap().try_into().unwrap();
    let stored = d.storage.get_invite(invite).await.unwrap().unwrap();
    assert_eq!(owed[0].record.expires_at, stored.expires_at);

    let mut work = claimed(NewWork::new(
        owed[0].record.kind.clone(),
        owed[0].payload.clone(),
    ));
    work.expires_at = stored.expires_at;
    let outcome = d.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    let sent = d.sent();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].0.eq_ignore_ascii_case("kim+shop@example.com"),
        "{}",
        sent[0].0
    );
    assert_eq!(Some(sent[0].2.as_str()), created.link.as_deref());
}

fn to_username(application: &Application, username: &str) -> v1::CreateInviteRequest {
    v1::CreateInviteRequest {
        application_id: Some(application.id.into()),
        destination: Some(v1::InviteDestination {
            to: Some(v1::invite_destination::To::LocalUsername(username.into())),
        }),
        ..Default::default()
    }
}

impl Delivering {
    /// An account reachable as `username`.
    async fn holder(&self, username: &str) -> ProfileId {
        let profile = stored_profile(self.storage.as_ref(), username).await;
        self.name(profile, username).await;
        profile
    }

    async fn name(&self, profile: ProfileId, username: &str) {
        let principal = Principal::new(profile, PrincipalType::Username, username);
        self.storage
            .save_principal(&principal, audit())
            .await
            .unwrap();
    }

    /// `profile` gives up `username`.
    async fn release(&self, profile: ProfileId, username: &str) {
        let principal = self
            .storage
            .get_principal_by_value(PrincipalType::Username, username)
            .await
            .unwrap()
            .unwrap();
        assert!(
            self.storage
                .unbind_principal(principal.id, profile, audit())
                .await
                .unwrap()
        );
    }

    /// Give `profile` the confirmed primary address `email`.
    async fn confirmed_address(&self, profile: ProfileId, email: &str) -> ProfileEmailId {
        let now = Timestamp::now();
        let contact = ProfileEmail {
            id: ProfileEmailId::new(),
            profile_id: profile,
            email: email.into(),
            label: EmailLabel::Work,
            custom_label: None,
            is_primary: true,
            verified: true,
            verified_at: Some(now),
            code_confirmed_at: None,
            created_at: now,
            updated_at: now,
        };
        self.storage
            .create_profile_email(&contact, audit())
            .await
            .unwrap();
        contact.id
    }

    /// Create an invitation for `username` under the command `key`.
    async fn invite_username(
        &self,
        inviter: ProfileId,
        username: &str,
        mail: bool,
        key: &str,
    ) -> Result<v1::Invite, EnrollmentError> {
        let operation = crate::test_support::operation(self.storage.as_ref(), key).await;
        Enrollment::new(self.storage.clone())
            .with_pages(action_pages(self.storage.clone()))
            .with_mail(keys(), provider(&self.storage, mail))
            .create_invite(
                Inviter::Administrator(inviter),
                operation,
                to_username(&self.application, username),
            )
            .await
    }

    /// The deliveries the store owes, as an attempt claims them.
    async fn owed_deliveries(&self) -> Vec<ClaimedWork> {
        self.storage
            .export_work()
            .await
            .unwrap()
            .into_iter()
            .filter(|work| work.record.kind.as_str() == INVITE_DELIVERY_KIND)
            .map(|work| claimed(NewWork::new(work.record.kind, work.payload)))
            .collect()
    }

    /// The invitations `profile` has on its list.
    async fn listed(&self, profile: ProfileId) -> Vec<InviteId> {
        self.storage
            .list_received_invitations(profile, 0, 10)
            .await
            .unwrap()
            .into_iter()
            .map(|(received, _)| received.invite_id)
            .collect()
    }
}

// An invitation for a username is listed to its holder with no address
// needed, in whatever case the inviter typed it; one with a confirmed primary
// address is mailed as well, as a separate work, so a failing provider never
// repeats or withholds the listing. Repeated after a crash, and after the
// holder dismissed it, the delivery lists nothing new. Bug prevented: a holder
// without mail unreachable, or an invitation returning after it was dismissed.
#[tokio::test]
async fn an_invitation_for_a_username_reaches_its_holder() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    let kim = d.holder("kim").await;
    let created = d
        .invite_username(admin, "Kim", true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d21")
        .await
        .unwrap();
    assert!(!format!("{created:?}").to_lowercase().contains("kim"));
    let invite: InviteId = created.id.unwrap().try_into().unwrap();
    let [work] = &d.owed_deliveries().await[..] else {
        panic!("one delivery is owed");
    };
    let nothing_more = WorkOutcome::DoneWith {
        result: None,
        follow_up: Vec::new(),
    };
    assert_eq!(d.handler.handle(work).await, nothing_more);
    assert_eq!(d.listed(kim).await, [invite]);

    // The same delivery once the holder has a confirmed address.
    d.confirmed_address(kim, "kim@example.com").await;
    assert!(
        d.storage
            .dismiss_received_invitation(kim, invite, audit())
            .await
            .unwrap()
    );
    let WorkOutcome::DoneWith { follow_up, .. } = d.handler.handle(work).await else {
        panic!("the delivery is done");
    };
    assert!(d.listed(kim).await.is_empty());
    assert!(d.sent().is_empty());
    let [mail] = <[NewWork; 1]>::try_from(follow_up).unwrap();
    let outcome = d.handler.handle(&claimed(mail)).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    assert_eq!(d.sent()[0].0, "kim@example.com");
}

// The inviter learns nothing about who holds a name: an unknown one is
// answered like a held one and owes nothing. Without a mail provider a
// username is still deliverable. Bug prevented: an invitation used to probe
// which accounts exist.
#[tokio::test]
async fn an_unknown_username_is_answered_as_a_held_one() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    d.holder("kim").await;
    let unknown = d
        .invite_username(
            admin,
            "nobody",
            false,
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d22",
        )
        .await
        .unwrap();
    assert!(d.owed_deliveries().await.is_empty());
    let held = d
        .invite_username(admin, "kim", false, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d23")
        .await
        .unwrap();
    assert_eq!(d.owed_deliveries().await.len(), 1);
    // Alike but for what differs between any two invitations.
    let shape = |invite: &v1::Invite| v1::Invite {
        id: None,
        code: String::new(),
        link: invite.link.as_ref().map(|_| String::new()),
        created_at: None,
        expires_at: invite.expires_at.map(|_| Default::default()),
        ..invite.clone()
    };
    assert_eq!(shape(&unknown), shape(&held));
}

// A name that passed to another account before the delivery ran delivers to
// neither. Bug prevented: an invitation meant for one user shown to the next
// holder of the name.
#[tokio::test]
async fn a_username_that_changed_hands_delivers_to_nobody() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    let kim = d.holder("kim").await;
    d.invite_username(admin, "kim", false, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d24")
        .await
        .unwrap();
    d.release(kim, "kim").await;
    let next = stored_profile(d.storage.as_ref(), "next").await;
    d.name(next, "kim").await;

    let outcome = d.handler.handle(&d.owed_deliveries().await[0]).await;
    assert!(matches!(outcome, WorkOutcome::Cancelled(_)), "{outcome:?}");
    assert!(d.listed(kim).await.is_empty());
    assert!(d.listed(next).await.is_empty());
}

/// What changes between the listing of an invitation and its mail.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    NameChangedHands,
    AddressRemoved,
}

// The mail owed once the invitation was listed goes only to the account the
// name was resolved to, at the address it had then: the name given to another
// account or the address removed since ends it, before its first attempt and
// before a retry alike, and nobody else is mailed instead. Bug prevented: the
// link sent to a mailbox the holder gave up, or for a name it no longer holds.
#[tokio::test]
async fn a_holders_mail_is_checked_again_before_each_attempt() {
    for meanwhile in [Meanwhile::NameChangedHands, Meanwhile::AddressRemoved] {
        for retried in [false, true] {
            let d = delivering().await;
            let admin = stored_profile(d.storage.as_ref(), "inviter").await;
            let kim = d.holder("kim").await;
            let address = d.confirmed_address(kim, "kim@example.com").await;
            d.invite_username(admin, "kim", true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d26")
                .await
                .unwrap();
            let listing = d.handler.handle(&d.owed_deliveries().await[0]).await;
            let WorkOutcome::DoneWith { follow_up, .. } = listing else {
                panic!("the invitation is listed: {listing:?}");
            };
            let [mail] = <[NewWork; 1]>::try_from(follow_up).unwrap();
            let mail = claimed(mail);
            if retried {
                d.sent.1.store(true, Ordering::Relaxed);
                let outcome = d.handler.handle(&mail).await;
                assert!(matches!(outcome, WorkOutcome::Retry(_)), "{outcome:?}");
                d.sent.1.store(false, Ordering::Relaxed);
            }
            match meanwhile {
                Meanwhile::NameChangedHands => {
                    d.release(kim, "kim").await;
                    let next = stored_profile(d.storage.as_ref(), "next").await;
                    d.name(next, "kim").await;
                    d.confirmed_address(next, "next@example.com").await;
                }
                Meanwhile::AddressRemoved => d
                    .storage
                    .delete_profile_email(address, audit())
                    .await
                    .unwrap(),
            }
            let outcome = d.handler.handle(&mail).await;
            assert!(
                matches!(outcome, WorkOutcome::Cancelled(_)),
                "{meanwhile:?}, retried {retried}: {outcome:?}"
            );
            assert!(d.sent().is_empty(), "{meanwhile:?}, retried {retried}");
        }
    }
}

// A qualified name, an address or a phone is no local username: refused and
// nothing created, even when a local account is spelled alike. Bug prevented:
// `kim#acme.corp` delivered to this installation's own `kim`.
#[tokio::test]
async fn a_name_of_another_authority_is_not_taken_for_a_local_one() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    d.holder("kim").await;
    for name in ["kim#acme.corp", "kim@example.com", "+380501234567", ""] {
        let refused = d
            .invite_username(admin, name, true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d25")
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused,
                EnrollmentError::InvalidField {
                    field: "destination.local_username",
                    ..
                }
            ),
            "{name}: {refused:?}"
        );
    }
    assert!(d.owed_deliveries().await.is_empty());
}

// What cannot be delivered is refused before an invitation exists: no mail
// provider, no address, no page to open. Bug prevented: an accepted
// invitation nobody would ever receive.
#[tokio::test]
async fn an_undeliverable_invitation_is_not_created() {
    let d = delivering().await;
    let admin = stored_profile(d.storage.as_ref(), "inviter").await;
    let enrollment = |mail: bool, pages: bool| {
        let enrollment =
            Enrollment::new(d.storage.clone()).with_mail(keys(), provider(&d.storage, mail));
        if pages {
            enrollment.with_pages(action_pages(d.storage.clone()))
        } else {
            enrollment
        }
    };
    let refused = async |enrollment: Enrollment, request, key| {
        let operation = crate::test_support::operation(d.storage.as_ref(), key).await;
        enrollment
            .create_invite(Inviter::Administrator(admin), operation, request)
            .await
            .unwrap_err()
    };
    let to = |address| to_email(&d.application, address);

    let without_provider = refused(
        enrollment(false, true),
        to("kim@example.com"),
        "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d12",
    )
    .await;
    assert!(matches!(
        without_provider,
        EnrollmentError::NotConfigured("email_provider")
    ));
    let no_address = refused(
        enrollment(true, true),
        to("kim"),
        "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d13",
    )
    .await;
    assert!(matches!(
        no_address,
        EnrollmentError::InvalidField {
            field: "destination.email",
            ..
        }
    ));
    // A label that cannot be shown creates nothing and names its field.
    let labelled = |inviter: &str, destination: &str| v1::CreateInviteRequest {
        display: Some(sid_proto::sid::v1::common::InviteDisplay {
            inviter_name: inviter.into(),
            destination_name: destination.into(),
        }),
        ..to("kim@example.com")
    };
    let overlong = "я".repeat(129);
    for (request, key, expected) in [
        (
            labelled(" ", "Sunday lunch"),
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d15",
            "display.inviter_name",
        ),
        (
            labelled("Alex", &overlong),
            "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d16",
            "display.destination_name",
        ),
    ] {
        let refusal = refused(enrollment(true, true), request, key).await;
        assert!(
            matches!(refusal, EnrollmentError::InvalidField { field, .. } if field == expected),
            "{refusal:?}"
        );
    }
    let to_installation = v1::CreateInviteRequest {
        application_id: None,
        ..to("kim@example.com")
    };
    let no_page = refused(
        enrollment(true, false),
        to_installation,
        "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d14",
    )
    .await;
    assert!(matches!(no_page, EnrollmentError::Page(_)), "{no_page:?}");

    let all = sid_core::models::InviteFilter::default();
    assert_eq!(d.storage.count_invites(&all).await.unwrap(), 1);
}

// The application's name is text in the HTML part, never markup, and the
// link survives both parts.
#[test]
fn the_name_and_the_link_are_escaped() {
    let (subject, body, text) = standard_text(&InvitationMail {
        mailbox: "kim@example.com".into(),
        site: None,
        application: Some("<b>Shop</b>".into()),
        display: None,
        link: SecretString::from("https://shop.example.com/join?a=1&invite=ABCD2345".to_owned()),
    });
    assert_eq!(subject, "You are invited to <b>Shop</b>");
    assert!(body.contains("an account for &lt;b&gt;Shop&lt;/b&gt;."));
    assert!(body.contains("href=\"https://shop.example.com/join?a=1&amp;invite=ABCD2345\""));
    assert!(text.contains("https://shop.example.com/join?a=1&invite=ABCD2345"));
}

// With labels the mail says who invites and to what, as text, and still names
// the application and the installation by SID's own records. Bug prevented: an
// application's words passing for the installation's, or as markup.
#[test]
fn the_labels_say_who_invites_and_to_what() {
    let (subject, body, text) = standard_text(&InvitationMail {
        mailbox: "kim@example.com".into(),
        site: Some("Example ID".into()),
        application: Some("Recipes".into()),
        display: Some(sid_core::models::InviteDisplay {
            inviter_name: "<i>Alex</i>".into(),
            destination_name: "Sunday lunch".into(),
        }),
        link: SecretString::from("https://recipes.example.com/join".to_owned()),
    });
    assert_eq!(subject, "<i>Alex</i> invited you to Sunday lunch");
    assert!(body.contains(
        "<p>&lt;i&gt;Alex&lt;/i&gt; invited you to Sunday lunch in Recipes. \
         This invitation was sent by Example ID.</p>"
    ));
    assert!(text.contains(
        "<i>Alex</i> invited you to Sunday lunch in Recipes. \
         This invitation was sent by Example ID.\n"
    ));
}
