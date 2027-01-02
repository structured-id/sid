// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation another site names in its signed request, confirmed by the
//! installation that delivered it: from the authorization, over the holder's
//! own decision where the site would learn something new of the account, to
//! the check the inviting site makes of the confirmation.

use std::sync::Mutex;
use std::time::SystemTime;

use sid_core::models::consent::{ClaimRequest, ClaimType};
use sid_core::models::{
    AuthorizationCode, AuthorizationOperationId, AuthorizationStatus, InvitationConfirmation,
    InviteId, MutationContext, OAuth2Client, OidcIssuer, Profile, ProfileEmail, ProfileEmailId,
    ProfileId, Session,
};
use sid_fed::invitation_notice::{ExpectedConfirmation, ReceivingSite};
use sid_proto::sid::v1::{OAuth2AuthorizeRequest, OAuth2AuthorizeResponse};

use super::*;
use crate::account::{
    DeliveredInvitation, InvitingSite, NoticedInvitation, NoticedInvitations, SentTo,
};
use crate::oauth::OAuth;
use crate::oauth::authorization::{Authorized, BrowserAuthorization};
use crate::oauth::consent::{
    ConsentError, ConsentReview, FlowView, Interaction, Submission, SubmittedDecision,
};
use crate::sign_in::SignIn;

/// The address the holder's account has.
const OWN: &str = "ann@sid.example.com";

/// The one invitation delivered here, whose it is and what it was sent to;
/// of nobody while the store cannot answer.
struct Delivered(InvitingSite, Mutex<Option<ProfileId>>, Mutex<SentTo>);

#[async_trait::async_trait]
impl NoticedInvitations for Delivered {
    async fn newest(&self, _: ProfileId, _: u64) -> sid_core::Result<Vec<NoticedInvitation>> {
        unreachable!("no list is shown")
    }

    async fn dismiss(
        &self,
        _: ProfileId,
        _: InviteId,
        _: MutationContext,
    ) -> sid_core::Result<bool> {
        unreachable!("nothing is dismissed")
    }

    async fn delivered_to(
        &self,
        from: &InvitingSite,
        holder: ProfileId,
    ) -> sid_core::Result<Option<DeliveredInvitation>> {
        let whose = self.1.lock().unwrap();
        let whose = whose.ok_or_else(|| sid_core::Error::Storage("away".into()))?;
        Ok(
            (*from == self.0 && holder == whose).then(|| DeliveredInvitation {
                shown: NoticedInvitation {
                    id: InviteId::generate(),
                    site_name: "Recipes".into(),
                    application_name: None,
                    open_url: "https://b.sid.example.com/auth/invitations/x".into(),
                    display: None,
                    received_at: jiff::Timestamp::UNIX_EPOCH,
                    expires_at: None,
                },
                sent_to: self.2.lock().unwrap().clone(),
            }),
        )
    }
}

/// An installation that delivered one invitation of the site `i`.
struct Confirming {
    i: Installed,
    issuer: OidcIssuer,
    client: OAuth2Client,
    oauth: OAuth,
    sign_in: SignIn,
    delivered: Arc<Delivered>,
}

async fn confirming() -> Confirming {
    let i = installed().await;
    i.enrolled().await;
    let (issuer, client) = registered_client(&i).await;
    let delivered = Arc::new(Delivered(
        InvitingSite {
            organization: i.organization.into_uuid(),
            site: site_id(),
            invitation: InviteId::generate().into_uuid(),
        },
        Mutex::new(None),
        Mutex::new(SentTo::Username("invited".into())),
    ));
    let mut oauth = crate::test_support::oauth(
        i.storage.clone(),
        &issuer,
        OrgId::generate(),
        i.recipient.clone(),
        Arc::new(RecordedPresentations::new(i.storage.clone())),
    );
    oauth.set_delivered_invitations(DeliveredInvitations::new(
        delivered.clone(),
        FederationSite::new(
            i.storage.clone(),
            keys(),
            i.recipient.clone(),
            i.organization,
        ),
    ));
    Confirming {
        sign_in: crate::test_support::sign_in(i.storage.clone()),
        issuer,
        client,
        oauth,
        delivered,
        i,
    }
}

/// How the holder answers the pages of one entry.
#[derive(Clone, Copy)]
struct Answers {
    /// Shares the email where it is asked for.
    email: bool,
    /// Accepts the invitation where it is asked about.
    invitation: bool,
}

/// One entry: the code it ended in, and for its consent page the address or
/// name the page asked the holder to let the site learn.
struct Entered {
    code: AuthorizationCode,
    page: Option<Option<SentTo>>,
}

impl Confirming {
    fn invitation(&self) -> Uuid {
        self.delivered.0.invitation
    }

    fn delivered_to(&self, holder: Option<ProfileId>) {
        *self.delivered.1.lock().unwrap() = holder;
    }

    fn sent_to(&self, destination: SentTo) {
        *self.delivered.2.lock().unwrap() = destination;
    }

    async fn holder(&self, name: &str) -> (Profile, Session) {
        let profile = Profile::new(Some(name));
        let created = AuditEntry::system("test", "holder").into();
        let stored = self.i.storage.create_profile(&profile, created).await;
        stored.unwrap();
        let signed_in = crate::test_support::password_sign_in(
            &self.sign_in,
            &profile,
            None,
            sid_authn::sign_in_delivery::CeremonyClient::Browser,
            None,
        )
        .await;
        let session = self.i.storage.get_session(signed_in.session_id).await;
        (profile, session.unwrap().unwrap())
    }

    /// The invited holder with [`OWN`], already entered once with nothing
    /// disclosed: the site knows the account by its Binding alone.
    async fn known(&self) -> (Profile, Session) {
        let (holder, session) = self.holder("invited").await;
        let now = jiff::Timestamp::now();
        let email = ProfileEmail {
            id: ProfileEmailId::new(),
            profile_id: holder.id,
            email: OWN.into(),
            label: sid_core::models::EmailLabel::default(),
            custom_label: None,
            is_primary: true,
            verified: true,
            verified_at: Some(now),
            code_confirmed_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let audit = AuditEntry::system("test", "email").into();
        let stored = self.i.storage.create_profile_email(&email, audit).await;
        stored.unwrap();
        let (request, _) = self.request("first", None).await;
        self.enter(&session, request, REFUSING).await;
        self.delivered_to(Some(holder.id));
        (holder, session)
    }

    async fn request(
        &self,
        state: &str,
        invitation: Option<Uuid>,
    ) -> (OAuth2AuthorizeRequest, [u8; 32]) {
        self.request_for(state, invitation, &[]).await
    }

    /// The site's request for `claims` under `state`, naming `invitation`,
    /// with the digest it keeps of what it signed.
    async fn request_for(
        &self,
        state: &str,
        invitation: Option<Uuid>,
        claims: &[ClaimRequest],
    ) -> (OAuth2AuthorizeRequest, [u8; 32]) {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let signed = self
            .i
            .site
            .sign_disclosure_request(&sid_authn::federated_entry::SignedEntry {
                issuer: &self.issuer.canonical_url,
                client_id: &self.client.client_id,
                redirect_uri: &self.client.redirect_uris[0],
                nonce: "n-1",
                state,
                code_challenge: challenge,
                not_after: jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300),
                claims,
                held_answer: None,
                invitation: invitation.map(|id| InviteId::from_uuid(id).unwrap()),
            })
            .await
            .unwrap();
        let statement: serde_json::Value = serde_json::from_slice(&signed.statement).unwrap();
        let claims = serde_json::json!({ "id_token": {
            sid_core::models::claim_mapping::PRESENTATION_CLAIM: {
                "essential": true,
                "sid_disclosure": statement,
            }
        }});
        let request = OAuth2AuthorizeRequest {
            client_id: self.client.client_id.clone(),
            redirect_uri: self.client.redirect_uris[0].clone(),
            response_type: "code".into(),
            scope: Some("openid".into()),
            state: Some(state.into()),
            code_challenge: Some(challenge.into()),
            code_challenge_method: Some("S256".into()),
            nonce: Some("n-1".into()),
            issuer_handle: self.issuer.handle.to_string(),
            claims: Some(claims.to_string()),
            ..Default::default()
        };
        (request, signed.digest)
    }

    async fn code(&self, answer: OAuth2AuthorizeResponse) -> AuthorizationCode {
        use sid_proto::sid::v1::o_auth2_authorize_response::Result::AuthorizationCode;
        let Some(AuthorizationCode(raw)) = answer.result else {
            panic!("an authorization code");
        };
        let hash = <sha2::Sha256 as sha2::Digest>::digest(raw.as_bytes());
        let stored = self.i.storage.get_auth_code_by_hash(&hash).await;
        stored.unwrap().expect("the stored code")
    }

    async fn review(&self, session: &Session, id: AuthorizationOperationId) -> ConsentReview {
        let (sign_in, issuer) = (&self.sign_in, &self.issuer);
        self.oauth
            .review_consent(sign_in, issuer, Some(session), Interaction::InProcess, id)
            .await
            .unwrap()
    }

    async fn submit(
        &self,
        session: &Session,
        review: &ConsentReview,
        decision: SubmittedDecision,
    ) -> Result<FlowView, ConsentError> {
        let submission = Submission {
            operation: review.operation.id,
            revision: review.operation.revision,
            csrf: review.csrf.to_vec(),
            decision,
        };
        let (sign_in, issuer) = (&self.sign_in, &self.issuer);
        self.oauth
            .submit_consent(
                sign_in,
                issuer,
                Some(session),
                Interaction::InProcess,
                submission,
            )
            .await
    }

    /// The entry of `session` by `request`, its holder answering its pages
    /// with `answers`.
    async fn enter(
        &self,
        session: &Session,
        request: OAuth2AuthorizeRequest,
        answers: Answers,
    ) -> Entered {
        let authorized = self
            .oauth
            .authorize_with(&self.client, &self.issuer, session, request, false)
            .await
            .unwrap();
        let mut page = None;
        let mut id = match authorized {
            Authorized::Code(answer) => {
                let code = self.code(answer).await;
                return Entered { code, page };
            }
            Authorized::ConsentOwed(held) | Authorized::PresentationOwed(held) => {
                self.oauth.hold_for_consent(&held).await.unwrap()
            }
        };
        loop {
            let review = self.review(session, id).await;
            let decision = if review.operation.status == AuthorizationStatus::AwaitingPresentation {
                assert_eq!(review.invitation, None, "nothing is left to ask");
                let held = review.presentation.clone().unwrap();
                SubmittedDecision::Present {
                    presented: held.shared,
                    attested: held.attested,
                }
            } else {
                let asked = review.invitation.as_ref().map(|i| i.sent_to.clone());
                let decision = approval(&review, answers);
                page = Some(asked);
                decision
            };
            self.submit(session, &review, decision).await.unwrap();
            let continued = self
                .oauth
                .continue_operation(&self.sign_in, &self.issuer, Some(session.clone()), id)
                .await
                .unwrap();
            id = match continued.outcome {
                BrowserAuthorization::Answer(answer) => {
                    let code = self.code(answer).await;
                    return Entered { code, page };
                }
                BrowserAuthorization::Consent { operation } => operation,
                _ => panic!("the approved entry is answered"),
            };
        }
    }

    /// Whether the inviting site takes `confirmed` for `invitation` in the
    /// entry whose request has `digest`, for the Binding of `holder`.
    async fn takes(
        &self,
        confirmed: &InvitationConfirmation,
        invitation: Uuid,
        digest: [u8; 32],
        holder: ProfileId,
    ) -> bool {
        let InvitationConfirmation::Site(jws) = confirmed else {
            panic!("the site's own statement");
        };
        let bindings = self.i.storage.list_service_bindings(holder).await.unwrap();
        let expected = ExpectedConfirmation {
            receiver: ReceivingSite {
                organization: self.i.organization.into_uuid(),
                site: site_id(),
            },
            invitation,
            binding: bindings[0].binding_id.into_uuid(),
            request: digest,
        };
        let policy = LoginSettings::default().status_policy;
        self.i
            .recipient
            .accept_invitation_confirmation(jws, &expected, &policy, SystemTime::now())
            .await
            .is_ok()
    }
}

const ACCEPTING: Answers = Answers {
    email: false,
    invitation: true,
};
const REFUSING: Answers = Answers {
    email: false,
    invitation: false,
};

/// The approval of `review` as the holder answers it; an invitation is
/// accepted only where the page asks about one.
fn approval(review: &ConsentReview, answers: Answers) -> SubmittedDecision {
    let sharing = if answers.email {
        ClaimSharing::Static
    } else {
        ClaimSharing::None
    };
    let choices = review.requests.iter();
    let choices = choices.map(|r| (r.claim_name.as_str(), sharing)).collect();
    let mut decision = client_opened(review, approve(choices));
    if let SubmittedDecision::Approve {
        link_invitation, ..
    } = &mut decision
    {
        *link_invitation = review.invitation.is_some() && answers.invitation;
    }
    decision
}

fn email_asked() -> [ClaimRequest; 1] {
    [ClaimRequest::optional("email", ClaimType::Data)]
}

// The holder an invitation was delivered to enters the inviting site with its
// request naming it: the code carries the site's confirmation, which the
// inviting site takes for that invitation, that request and that Binding
// only. At the first entry the page asks nothing of the invitation; at a
// later one, the site knowing the account but not whose the invited name is,
// it does. Bug prevented: the invitation lost over the review, and the
// invited user refused as uninvited, or a confirmation of one entry taken in
// another.
#[tokio::test]
async fn a_delivered_invitation_is_confirmed_to_the_site_that_named_it() {
    let c = confirming().await;
    let (holder, session) = c.holder("invited").await;
    c.delivered_to(Some(holder.id));
    let invited = SentTo::Username("invited".into());
    for (state, asked) in [("first", None), ("later", Some(invited))] {
        let (request, digest) = c.request(state, Some(c.invitation())).await;
        let entered = c.enter(&session, request, ACCEPTING).await;
        assert_eq!(entered.page, Some(asked), "{state}");
        let confirmed = entered.code.invitation_confirmation.expect(state);
        assert!(
            c.takes(&confirmed, c.invitation(), digest, holder.id).await,
            "{state}"
        );
        let other = InviteId::generate().into_uuid();
        assert!(!c.takes(&confirmed, other, digest, holder.id).await);
        assert!(
            !c.takes(&confirmed, c.invitation(), [0; 32], holder.id)
                .await
        );
    }
}

// Another holder's entry, one naming an invitation not delivered here, one
// naming none and one whose delivery cannot be read now are all ordinary
// entries: signed in, with nothing asked of an invitation and nothing
// confirmed. Bug prevented: whoever holds the reference of an invitation
// entering by it, or a sign-in failing over an invitation it does not need.
#[tokio::test]
async fn an_invitation_of_nobody_here_is_not_confirmed() {
    let c = confirming().await;
    let (holder, _) = c.holder("invited").await;
    let (other, session) = c.holder("another").await;
    let named = Some(c.invitation());
    let unknown = Some(InviteId::generate().into_uuid());
    for (state, whose, invitation) in [
        ("another holder's", Some(holder.id), named),
        ("not delivered here", Some(other.id), unknown),
        ("none named", Some(other.id), None),
        ("unreadable", None, named),
    ] {
        c.delivered_to(whose);
        let (request, _) = c.request(state, invitation).await;
        let entered = c.enter(&session, request, ACCEPTING).await;
        assert!(entered.code.presentation.is_some(), "{state}");
        assert_eq!(entered.page.flatten(), None, "{state}");
        assert_eq!(entered.code.invitation_confirmation, None, "{state}");
    }
}

// The site knows the account but was never told the invited address: the
// holder is asked before it learns whose the address is. Declining signs in
// all the same, with no confirmation, and the next entry asks again. A
// request that admits no page is answered with an ordinary code, never with
// an error that would tell the site of the question. Bug prevented: an
// invitation sent to an address tying it to an account the site knows under
// its Binding alone, without the holder's word.
#[tokio::test]
async fn the_holder_decides_whether_a_known_site_learns_the_address() {
    let c = confirming().await;
    let (_, session) = c.known().await;
    let invited = SentTo::Email(OWN.into());
    c.sent_to(invited.clone());
    let named = Some(c.invitation());

    let (mut silent, _) = c.request("silent", named).await;
    silent.prompt = Some("none".into());
    let entered = c.enter(&session, silent, ACCEPTING).await;
    assert_eq!(entered.page, None);
    assert!(entered.code.presentation.is_some());
    assert_eq!(entered.code.invitation_confirmation, None);

    for (state, answers) in [("declined", REFUSING), ("accepted", ACCEPTING)] {
        let (request, _) = c.request(state, named).await;
        let entered = c.enter(&session, request, answers).await;
        assert_eq!(entered.page, Some(Some(invited.clone())), "{state}");
        assert!(entered.code.presentation.is_some(), "{state}");
        assert_eq!(
            entered.code.invitation_confirmation.is_some(),
            answers.invitation,
            "{state}"
        );
    }
}

// Sharing the invited address on the same page does not accept the
// invitation: each is its own decision. Once the address itself is shared
// with the site, a later entry asks nothing and confirms; an invitation to
// another address of the account is asked about again, and its answer holds
// through the presentation of the shared values that follows the page. Bug
// prevented: a refusal overridden by the address becoming known, a needless
// question, or one address of an account taken for another.
#[tokio::test]
async fn a_shared_address_is_known_and_another_is_not() {
    let c = confirming().await;
    let (_, session) = c.known().await;
    c.sent_to(SentTo::Email(OWN.into()));
    let named = Some(c.invitation());
    let sharing = Answers {
        email: true,
        invitation: false,
    };

    let (request, _) = c.request_for("sharing", named, &email_asked()).await;
    let entered = c.enter(&session, request, sharing).await;
    assert!(entered.page.flatten().is_some());
    assert_eq!(entered.code.invitation_confirmation, None);

    for (state, claims) in [("identity", &[][..]), ("email", &email_asked()[..])] {
        let (request, _) = c.request_for(state, named, claims).await;
        let entered = c.enter(&session, request, REFUSING).await;
        assert_eq!(entered.page, None, "{state}");
        assert!(entered.code.invitation_confirmation.is_some(), "{state}");
    }

    let second = SentTo::Email("second@sid.example.com".into());
    c.sent_to(second.clone());
    for (state, answers) in [("declined", REFUSING), ("accepted", ACCEPTING)] {
        let (request, _) = c.request_for(state, named, &email_asked()).await;
        let entered = c.enter(&session, request, answers).await;
        assert_eq!(entered.page, Some(Some(second.clone())), "{state}");
        assert_eq!(
            entered.code.invitation_confirmation.is_some(),
            answers.invitation,
            "{state}"
        );
    }
}

// A decision stands on what its page asked: an invitation accepted where the
// page asked about none is refused, one that ended since makes the page
// stale, and a repeat after a lost reply is the same decision only with the
// same answer. Bug prevented: a page that never named the invitation
// confirming it, or a repeat turning a refusal into an acceptance.
#[tokio::test]
async fn an_invitation_is_accepted_only_as_the_page_asked() {
    let c = confirming().await;
    let (holder, session) = c.known().await;
    let held = async |state: &str| {
        let (request, _) = c.request(state, Some(c.invitation())).await;
        let authorized = c
            .oauth
            .authorize_with(&c.client, &c.issuer, &session, request, false)
            .await
            .unwrap();
        let Authorized::ConsentOwed(held) = authorized else {
            panic!("the holder is asked");
        };
        c.oauth.hold_for_consent(&held).await.unwrap()
    };
    let (_, newcomer) = c.holder("newcomer").await;
    let (request, _) = c.request("unasked", None).await;
    let authorized = c
        .oauth
        .authorize_with(&c.client, &c.issuer, &newcomer, request, false)
        .await
        .unwrap();
    let Authorized::ConsentOwed(unasked) = authorized else {
        panic!("the client is approved first");
    };
    let unasked = c.oauth.hold_for_consent(&unasked).await.unwrap();
    let review = c.review(&newcomer, unasked).await;
    let forced = || SubmittedDecision::Approve {
        choices: Vec::new(),
        presented: Vec::new(),
        attested: Vec::new(),
        link_invitation: true,
    };
    let refused = c.submit(&newcomer, &review, forced()).await;
    assert!(matches!(refused, Err(ConsentError::NoInvitation)));

    let review = c.review(&session, held("ended").await).await;
    c.delivered_to(Some(newcomer.profile_id));
    let stale = c.submit(&session, &review, forced()).await;
    assert!(matches!(stale, Err(ConsentError::Stale)));
    c.delivered_to(Some(holder.id));

    let review = c.review(&session, held("repeated").await).await;
    for _ in 0..2 {
        let declined = approval(&review, REFUSING);
        c.submit(&session, &review, declined).await.unwrap();
    }
    assert!(c.submit(&session, &review, forced()).await.is_err());
}
