// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation another site names in its signed request, confirmed by the
//! installation that delivered it: from the authorization to the check the
//! inviting site makes of the confirmation.

use std::sync::Mutex;
use std::time::SystemTime;

use sid_core::models::{
    AuthorizationCode, InvitationConfirmation, InviteId, MutationContext, OAuth2Client, OidcIssuer,
    Profile, ProfileId, Session,
};
use sid_fed::invitation_notice::{ExpectedConfirmation, ReceivingSite};
use sid_proto::sid::v1::{OAuth2AuthorizeRequest, OAuth2AuthorizeResponse};

use super::*;
use crate::account::{InvitingSite, NoticedInvitation, NoticedInvitations};
use crate::oauth::OAuth;
use crate::oauth::authorization::{Authorized, BrowserAuthorization};
use crate::oauth::consent::{Interaction, Submission};
use crate::sign_in::SignIn;

/// The one invitation delivered here and whose it is; none while the store
/// cannot answer.
struct Delivered(InvitingSite, Mutex<Option<ProfileId>>);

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

    async fn delivered_to(&self, from: &InvitingSite, holder: ProfileId) -> sid_core::Result<bool> {
        let whose = self.1.lock().unwrap();
        let whose = whose.ok_or_else(|| sid_core::Error::Storage("away".into()))?;
        Ok(*from == self.0 && holder == whose)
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

impl Confirming {
    fn invitation(&self) -> Uuid {
        self.delivered.0.invitation
    }

    fn delivered_to(&self, holder: Option<ProfileId>) {
        *self.delivered.1.lock().unwrap() = holder;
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

    /// The site's request for identity alone under `state`, naming
    /// `invitation`, with the digest it keeps of what it signed.
    async fn request(
        &self,
        state: &str,
        invitation: Option<Uuid>,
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
                claims: &[],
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

    /// The code `session` authorizes for `request`, its holder approving the
    /// client when asked; whether it was asked.
    async fn authorized(
        &self,
        session: &Session,
        request: OAuth2AuthorizeRequest,
    ) -> (AuthorizationCode, bool) {
        let authorized = self
            .oauth
            .authorize_with(&self.client, &self.issuer, session, request, false)
            .await
            .unwrap();
        let held = match authorized {
            Authorized::Code(answer) => return (self.code(answer).await, false),
            Authorized::ConsentOwed(held) => held,
            Authorized::PresentationOwed(_) => panic!("an entry by identity opens no value"),
        };
        let id = self.oauth.hold_for_consent(&held).await.unwrap();
        let review = self
            .oauth
            .review_consent(
                &self.sign_in,
                &self.issuer,
                Some(session),
                Interaction::InProcess,
                id,
            )
            .await
            .unwrap();
        let submission = Submission {
            operation: id,
            revision: review.operation.revision,
            csrf: review.csrf.to_vec(),
            decision: client_opened(&review, approve(Vec::new())),
        };
        self.oauth
            .submit_consent(
                &self.sign_in,
                &self.issuer,
                Some(session),
                Interaction::InProcess,
                submission,
            )
            .await
            .unwrap();
        let continued = self
            .oauth
            .continue_operation(&self.sign_in, &self.issuer, Some(session.clone()), id)
            .await
            .unwrap();
        let BrowserAuthorization::Answer(answer) = continued.outcome else {
            panic!("the approved entry is answered");
        };
        (self.code(answer).await, true)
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

// The holder an invitation was delivered to enters the inviting site with its
// request naming it: the code carries the site's confirmation, which the
// inviting site takes for that invitation, that request and that Binding
// only. So it does when the holder had to approve the client first, and when
// the approval stands and the code is issued at once. Bug prevented: the
// invitation lost over the review, and the invited user refused as uninvited,
// or a confirmation of one entry taken in another.
#[tokio::test]
async fn a_delivered_invitation_is_confirmed_to_the_site_that_named_it() {
    let c = confirming().await;
    let (holder, session) = c.holder("invited").await;
    c.delivered_to(Some(holder.id));
    for (state, reviewed) in [("s-1", true), ("s-2", false)] {
        let (request, digest) = c.request(state, Some(c.invitation())).await;
        let (code, asked) = c.authorized(&session, request).await;
        assert_eq!(asked, reviewed, "{state}");
        let confirmed = code.invitation_confirmation.expect(state);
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
// entries: signed in, with nothing confirmed. Bug prevented: whoever holds
// the reference of an invitation entering by it, or a sign-in failing over an
// invitation it does not need.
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
        let (code, _) = c.authorized(&session, request).await;
        assert!(code.presentation.is_some(), "{state}");
        assert_eq!(code.invitation_confirmation, None, "{state}");
    }
}
