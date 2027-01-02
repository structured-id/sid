// SPDX-License-Identifier: AGPL-3.0-only
//! An application invites a user and gets its own data back with the user who
//! signed in by that invitation: from the service that creates the invite to
//! the guarded read of the result over HTTP, on SQLite and on PostgreSQL.

#![cfg(feature = "http")]

use crate::common;
use crate::served_issuer::{CLIENT, ServedIssuer, Tokens, http, over_http, serve, tokens};

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use serde_json::Value;
use sid_core::models::machine_user::{MachineCredentialType, MachineOwner, MachineUserCredential};
use sid_core::models::{
    ACCEPTANCE_READ, ApplicationId, ApplicationPages, AuditEntry, INVITE_CREATE, Invite, InviteId,
    InviteRedemption, MAX_APPLICATION_PAYLOAD, MachineUser, PagePurpose, Principal, PrincipalType,
    Profile, ProfileId, ProjectId, ProtectedResource, ReceivedInvitation, ResourceAccess,
    RevocationReason, RoleAssignment, RoleAssignmentPrincipal, SessionEnd,
};
use sid_infra::authn::access::{Access, AccessRules};
use sid_plugin::StorageBackend;
use sid_plugin::history_keys::HistoryKeyStore;
use sid_proto::sid::v1::admin::enrollment_service_server::{
    EnrollmentService, EnrollmentServiceServer,
};
use sid_proto::sid::v1::admin::{CreateInviteRequest, InviteDestination, invite_destination::To};
use sid_proto::sid::v1::authn::auth_flow_service_server::AuthFlowService;
use sid_proto::sid::v1::authn::{
    ConsentDecision, ConsentDetails, GetConsentRequest, SubmitConsentRequest,
};
use sid_server::grpc::auth_flow_service::AuthFlowServiceImpl;
use sid_server::grpc::enrollment_service::{EnrollmentServiceImpl, InviteServices};
use sid_storage::sqlite::SqliteBackend;
use tonic::{Code, Request, Status};

/// What the application asks for; its organization's own use covers the email
/// but never the username, which it does not ask for.
const SCOPE: &str = "openid email enrollment.acceptance.read";
const MACHINE: &str = "mu_inviter";
const MACHINE_SECRET: &str = "inviter-secret";
/// Bytes no text encoding keeps.
const DATA: &[u8] = &[0, 0xff, b'\n', b'{', 0x80];

/// Run `scenario` on both stores.
macro_rules! on_stores {
    ($scenario:ident, $sqlite:ident, $postgres:ident) => {
        #[tokio::test]
        async fn $sqlite() {
            let dir = tempfile::tempdir().expect("data directory");
            let path = dir.path().join("sid.db");
            let sqlite = SqliteBackend::new(path.to_str().expect("UTF-8 path"))
                .await
                .expect("SQLite store");
            let keys = Arc::new(sqlite.history_keys());
            $scenario(installation(Arc::new(sqlite), keys).await).await;
        }

        #[tokio::test]
        async fn $postgres() {
            sid_storage::testing::in_isolated_postgres(|storage| async move {
                let keys = Arc::new(sid_storage::PgHistoryKeyStore::new(storage.pool().clone()));
                $scenario(installation(Arc::new(storage), keys).await).await;
            })
            .await;
        }
    };
}

#[path = "accepted_invitations/confirmed_return.rs"]
mod confirmed_return;

struct Installation {
    served: ServedIssuer,
    enrollment: Arc<EnrollmentServiceImpl>,
    /// The enrollment API, behind the access guard.
    api: String,
    resource: ProtectedResource,
    /// The inviting application.
    application: ApplicationId,
    machine: MachineUser,
}

fn audit() -> sid_core::models::MutationContext {
    AuditEntry::system("test", "invitation").into()
}

/// An installation whose own application has an invitation page and may read
/// acceptances, a service that may ask for invites, and a signed-in user
/// `alice`.
async fn installation(
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn HistoryKeyStore>,
) -> Installation {
    let mut client = common::test_client();
    client.allowed_scopes = SCOPE.split(' ').map(String::from).collect();
    client.allowed_scopes.push("offline_access".into());
    let application = client.application_id;
    let alice = Profile::new(Some("alice"));
    storage.create_profile(&alice, audit()).await.unwrap();
    storage
        .save_principal(
            &Principal::new(alice.id, PrincipalType::Username, "alice"),
            audit(),
        )
        .await
        .unwrap();
    let served = serve(storage, keys, client, alice).await;
    let storage = &served.storage;

    let mut app = storage.get_application(application).await.unwrap().unwrap();
    app.operated_by_organization = true;
    app.pages = Some(
        ApplicationPages::register(
            "https://app.sid.example.com",
            [(PagePurpose::Invitation, "/invitation".to_owned())],
            None,
        )
        .unwrap(),
    );
    assert!(storage.update_application(&app, audit()).await.unwrap());

    let machine = MachineUser::new(ProjectId::SYSTEM, MACHINE, "Inviter", MachineOwner::System);
    storage
        .create_machine_user(&machine, audit())
        .await
        .unwrap();
    storage
        .add_machine_credential(
            &MachineUserCredential::new(
                machine.id,
                "kid_inviter",
                MachineCredentialType::ClientSecret,
                sid_authn::bearer_secret::verifier_of(MACHINE_SECRET),
            ),
            None,
            audit(),
        )
        .await
        .unwrap();
    let resource =
        sid_authn::issuer::ensure_enrollment_api_resource(storage.as_ref(), &served.issuer)
            .await
            .unwrap();
    for (caller, scope) in [(CLIENT, ACCEPTANCE_READ), (MACHINE, INVITE_CREATE)] {
        let access = ResourceAccess {
            client_id: caller.into(),
            resource_id: resource.id,
            scopes: vec![scope.into()],
            created_at: jiff::Timestamp::now(),
        };
        storage.set_resource_access(&access, audit()).await.unwrap();
    }

    let tokens = sid_authn::resource_token::ResourceTokenVerifier::new(
        served.issuers.clone(),
        served.issuer.clone(),
        resource.indicator.clone(),
    )
    .await
    .unwrap();
    let verifier = served.jwt.shared_verifier();
    let enrollment = Arc::new(
        EnrollmentServiceImpl::new(storage.clone(), verifier.clone(), served.revocation.clone())
            .with_action_pages(common::action_pages(storage.clone()))
            .with_mail(
                common::test_key_manager(),
                common::test_mail_settings(storage.clone()),
            )
            .with_invite_services(InviteServices {
                engine: Arc::new(sid_authz::CeAuthzEngine::new(storage.clone())),
                tokens: Arc::new(tokens),
                resource: resource.id,
            }),
    );
    // As the server wires it.
    let access = Access::new(
        Arc::new(AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap()),
        verifier,
        served.revocation.clone(),
        storage.clone(),
        served.revocation.clone(),
    )
    .with_service_tokens(
        "sid.v1.admin.EnrollmentService",
        enrollment.invite_tokens().unwrap(),
    );
    let guarded = Arc::new(access)
        .guard(EnrollmentServiceServer::from_arc(enrollment.clone()))
        .unwrap();
    let api = over_http(tonic::service::Routes::new(guarded)).await;
    Installation {
        enrollment,
        api,
        resource,
        application,
        machine,
        served,
    }
}

/// `message` as one new command of `token`'s.
fn bearing<T>(token: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    let bearer = format!("Bearer {token}").parse().unwrap();
    request.metadata_mut().insert("authorization", bearer);
    common::name_new_command(request.metadata_mut());
    request
}

/// Where the application's sign-in went.
enum SignIn {
    Code(String),
    /// The review of a decision the user owes.
    Review(Box<Review>),
}

struct Review {
    operation: sid_core::models::AuthorizationOperationId,
    details: ConsentDetails,
}

impl SignIn {
    fn code(self) -> String {
        match self {
            Self::Code(code) => code,
            Self::Review(review) => panic!("a decision is owed: {:?}", review.details),
        }
    }

    fn review(self) -> Review {
        match self {
            Self::Code(_) => panic!("no decision was asked for"),
            Self::Review(review) => *review,
        }
    }
}

impl Installation {
    fn storage(&self) -> &dyn StorageBackend {
        self.served.storage.as_ref()
    }

    async fn administrator(&self) -> String {
        common::administrator_token(&self.served.jwt, self.storage()).await
    }

    /// An invite of the application with `data`, by an administrator, for
    /// `destination` or shared by hand.
    async fn invite(&self, data: Option<&[u8]>, destination: Option<&str>) -> Invite {
        let created = self
            .enrollment
            .create_invite(bearing(
                &self.administrator().await,
                CreateInviteRequest {
                    max_uses: 1,
                    application_id: Some(self.application.into()),
                    application_payload: data.map(<[u8]>::to_vec),
                    destination: destination.map(|name| InviteDestination {
                        to: Some(To::LocalUsername(name.to_owned())),
                    }),
                    ..Default::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        self.stored(created.id.unwrap().try_into().unwrap()).await
    }

    async fn stored(&self, id: InviteId) -> Invite {
        self.storage().get_invite(id).await.unwrap().unwrap()
    }

    /// Record `invite` as delivered to `profile`.
    async fn delivered(&self, invite: &Invite, profile: ProfileId) {
        let received = ReceivedInvitation {
            invite_id: invite.id,
            profile_id: profile,
            received_at: jiff::Timestamp::now(),
            dismissed: false,
        };
        let stored = self.storage().receive_invitation(&received, audit()).await;
        assert!(stored.unwrap());
    }

    /// The user's sign-in to the application with `named` parameters, asking
    /// to read acceptances.
    async fn sign_in(&self, named: &[(&str, &str)]) -> SignIn {
        let mut extra = vec![("resource", self.resource.indicator.as_str())];
        extra.extend_from_slice(named);
        self.answered(self.served.browse(SCOPE, &extra).await).await
    }

    /// What the sign-in that `sent` the browser on came to.
    async fn answered(&self, sent: url::Url) -> SignIn {
        let query: HashMap<String, String> = sent.query_pairs().into_owned().collect();
        if let Some(code) = query.get("code") {
            return SignIn::Code(code.clone());
        }
        let operation = query
            .get("operation")
            .unwrap_or_else(|| panic!("neither a code nor a review: {sent}"));
        let operation = sid_core::models::AuthorizationOperationId::parse(operation).unwrap();
        let details = self
            .flow()
            .get_consent(self.page_request(GetConsentRequest {
                operation_id: Some(operation.into()),
            }))
            .await
            .unwrap()
            .into_inner();
        SignIn::Review(Box::new(Review { operation, details }))
    }

    fn flow(&self) -> AuthFlowServiceImpl {
        AuthFlowServiceImpl::new(self.served.auth.clone())
    }

    /// `message` as the sign-in page of the user's browser sends it.
    fn page_request<T>(&self, message: T) -> Request<T> {
        let mut request = Request::new(message);
        let metadata = request.metadata_mut();
        metadata.insert("origin", common::SIGN_IN_ORIGIN.parse().unwrap());
        metadata.insert("cookie", self.served.cookie.parse().unwrap());
        let issuer = self.served.issuer.clone();
        request
            .extensions_mut()
            .insert(sid_authn::issuer::AddressedIssuer(issuer));
        request
    }

    /// Approve what `review` shows, agreeing to link the invitation or not;
    /// the code the application gets.
    async fn approve(&self, review: Review, link_invitation: bool) -> String {
        let approval = SubmitConsentRequest {
            operation_id: Some(review.operation.into()),
            revision: review.details.revision,
            csrf_token: review.details.csrf_token,
            decision: ConsentDecision::Approve as i32,
            choices: vec![],
            presented: vec![],
            attested: vec![],
            link_invitation,
        };
        let state = self
            .flow()
            .submit_consent(self.page_request(approval))
            .await
            .unwrap()
            .into_inner();
        let sent = self.served.follow(&state.continuation_uri.unwrap()).await;
        let code = sent.query_pairs().find(|(name, _)| name == "code");
        code.unwrap_or_else(|| panic!("no code: {sent}"))
            .1
            .into_owned()
    }

    async fn redeem(&self, code: &str) -> Tokens {
        tokens(self.served.redeem(code).await).await
    }

    /// Let the user agree once to what every sign-in of the application asks,
    /// so a later review is about an invitation alone.
    async fn agreed(&self) {
        let review = self.sign_in(&[]).await.review();
        assert!(review.details.invitation.is_none());
        self.approve(review, false).await;
    }

    /// The enrollment API's answer to a GET of `path` with `access`.
    async fn get(&self, path: &str, access: &str) -> (u16, Value) {
        let answered = http()
            .get(format!("{}{path}", self.api))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .await
            .unwrap();
        (
            answered.status().as_u16(),
            answered.json().await.unwrap_or_default(),
        )
    }

    async fn read(&self, access: &str) -> (u16, Value) {
        self.get("/v1/enrollment/accepted-invitation", access).await
    }

    /// The result `access` reads: of `invite`, for alice, with exactly `data`.
    async fn assert_accepted(&self, access: &str, invite: &Invite, data: Option<&[u8]>) {
        let (status, body) = self.read(access).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["subject"], self.served.profile.id.to_string());
        self.assert_result(&body, invite, data);
    }

    /// `body` is the result of `invite` with exactly `data`.
    fn assert_result(&self, body: &Value, invite: &Invite, data: Option<&[u8]>) {
        let field = |snake: &str, camel: &str| body.get(snake).or(body.get(camel)).cloned();
        let id = field("invite_id", "inviteId").expect("the invite");
        // ProtoJSON writes `bytes` as standard base64.
        let bytes = |value: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(value.as_str().unwrap())
                .unwrap()
        };
        assert_eq!(bytes(&id["value"]), invite.id.as_uuid().as_bytes());
        let returned = field("application_payload", "applicationPayload")
            .filter(|data| !data.is_null())
            .map(|data| bytes(&data));
        assert_eq!(returned.as_deref(), data);
    }

    async fn assert_nothing(&self, access: &str) {
        let (status, body) = self.read(access).await;
        assert_eq!(status, 404, "{body}");
    }

    /// The service's own token for the enrollment API.
    async fn machine_token(&self) -> String {
        let answered = self
            .served
            .post(
                "token",
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", MACHINE),
                    ("client_secret", MACHINE_SECRET),
                    ("resource", self.resource.indicator.as_str()),
                ],
            )
            .await;
        let body: Value = answered.json().await.unwrap();
        body["access_token"].as_str().expect("a token").to_owned()
    }

    /// Assign the invite issuer role to the service, scoped by `scoped`.
    async fn assign(&self, scoped: impl FnOnce(RoleAssignment) -> RoleAssignment) {
        let role = sid_authz::builtin::ensure_invite_issuer_role(self.storage())
            .await
            .unwrap();
        let principal = RoleAssignmentPrincipal::MachineUser(self.machine.id);
        self.storage()
            .create_role_assignment(&scoped(RoleAssignment::new(principal, role.id)), audit())
            .await
            .unwrap();
    }
}

fn reference(invite: &Invite) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(invite.id.as_uuid().as_bytes())
}

/// An invite shared by hand is accepted by whoever signs in with its code:
/// the application reads its bytes unchanged, by every token of that sign-in
/// and of a repeated one, and no use is spent. Nothing is accepted before the
/// code is exchanged, and a sign-in naming no invite, or only the reference,
/// which anyone may have seen, reads nothing.
/// Bug prevented: data given for a mere visit, a second use spent for an
/// existing account, or a lost answer losing the result.
async fn a_shared_invite(i: Installation) {
    i.agreed().await;
    // Every byte value, as long as data may be.
    let longest: Vec<u8> = (0..=u8::MAX)
        .cycle()
        .take(MAX_APPLICATION_PAYLOAD)
        .collect();
    for data in [None, Some(&b""[..]), Some(DATA), Some(&longest[..])] {
        let invite = i.invite(data, None).await;
        let code = i.sign_in(&[("invite", &invite.code)]).await.code();
        let standing = i
            .storage()
            .invitation_standing(i.served.profile.id, invite.id)
            .await
            .unwrap();
        assert_eq!(standing.accepted_at, None, "the code is not exchanged yet");

        let issued = i.redeem(&code).await;
        i.assert_accepted(&issued.access, &invite, data).await;
        i.assert_accepted(&issued.access, &invite, data).await;
        let refreshed = tokens(i.served.refresh(&issued.refresh).await).await;
        i.assert_accepted(&refreshed.access, &invite, data).await;

        let again = i.sign_in(&[("invite", &invite.code)]).await.code();
        i.assert_accepted(&i.redeem(&again).await.access, &invite, data)
            .await;
        assert_eq!(i.stored(invite.id).await.use_count, 0);

        let plain = i.sign_in(&[]).await.code();
        i.assert_nothing(&i.redeem(&plain).await.access).await;
    }

    let unseen = i.invite(Some(DATA), None).await;
    let named = i.sign_in(&[("invitation", &reference(&unseen))]).await;
    i.assert_nothing(&i.redeem(&named.code()).await.access)
        .await;
}

on_stores!(
    a_shared_invite,
    a_shared_invite_on_sqlite,
    a_shared_invite_on_postgres
);

/// An invite addressed to a username is accepted by its holder alone, after
/// agreeing that the application learns the account is the one it invited.
/// Declined, the sign-in goes on and the application learns nothing; asked
/// again and agreed, it gets the data, and no repetition asks any more.
/// Another user's invite is neither asked about nor given.
/// Bug prevented: a name linked to an account without its holder's word, and
/// a forwarded link giving one user's invitation to another.
async fn an_addressed_invite(i: Installation) {
    i.agreed().await;
    let invite = i.invite(Some(DATA), Some("alice")).await;
    i.delivered(&invite, i.served.profile.id).await;
    let named = reference(&invite);
    let named = [("invitation", named.as_str())];

    let review = i.sign_in(&named).await.review();
    let asked = review.details.invitation.as_ref().expect("the invitation");
    assert_eq!(asked.application_name, "Test App");
    let declined = i.redeem(&i.approve(review, false).await).await;
    i.assert_nothing(&declined.access).await;

    let review = i.sign_in(&named).await.review();
    let accepted = i.redeem(&i.approve(review, true).await).await;
    i.assert_accepted(&accepted.access, &invite, Some(DATA))
        .await;
    i.assert_nothing(&declined.access).await;
    let again = i.sign_in(&named).await.code();
    i.assert_accepted(&i.redeem(&again).await.access, &invite, Some(DATA))
        .await;

    let bob = Profile::new(Some("bob"));
    i.storage().create_profile(&bob, audit()).await.unwrap();
    i.storage()
        .save_principal(
            &Principal::new(bob.id, PrincipalType::Username, "bob"),
            audit(),
        )
        .await
        .unwrap();
    let others = i.invite(Some(DATA), Some("bob")).await;
    i.delivered(&others, bob.id).await;
    for named in [
        ("invite", others.code.clone()),
        ("invitation", reference(&others)),
    ] {
        let code = i.sign_in(&[(named.0, &named.1)]).await.code();
        i.assert_nothing(&i.redeem(&code).await.access).await;
    }
}

on_stores!(
    an_addressed_invite,
    an_addressed_invite_on_sqlite,
    an_addressed_invite_on_postgres
);

/// An invite whose holder another authority keeps is accepted only by a
/// sign-in that authority confirmed. A session without its word is sent to
/// sign in once, so that the entry asks for it; back with the same session,
/// or under `prompt=none`, the sign-in completes and accepts nothing. In an
/// installation closed to registration it changes nothing for the account
/// that is there already.
/// Bug prevented: a forwarded notice accepted by another user, and a user
/// sent between the sign-in page and the application for ever.
async fn an_invite_confirmed_elsewhere(i: Installation) {
    i.agreed().await;
    let mut policy = sid_core::models::SecurityPolicy::ce_default().enrollment;
    policy.mode = sid_core::models::EnrollmentMode::InviteOnly;
    i.storage()
        .set_enrollment_policy(&policy, audit())
        .await
        .unwrap();
    let mut invite = i.invite(None, None).await;
    invite.id = InviteId::generate();
    invite.code = sid_core::models::generate_invite_code();
    invite.addressee = Some(sid_core::models::InviteAddressee::FederatedHolder);
    let data = sid_core::models::ApplicationPayload::new(DATA.to_vec()).unwrap();
    i.storage()
        .create_invite_with_payload(&invite, &data, audit())
        .await
        .unwrap();

    let named = reference(&invite);
    let resource = ("resource", i.resource.indicator.as_str());
    let sent = i
        .served
        .browse(SCOPE, &[resource, ("invitation", &named)])
        .await;
    assert_eq!(sent.path(), "/sign-in", "{sent}");
    let (_, back) = sent.query_pairs().find(|(name, _)| name == "rd").unwrap();
    let answered = i.served.follow(&back).await;
    let (_, code) = answered
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap_or_else(|| panic!("not completed: {answered}"));
    i.assert_nothing(&i.redeem(&code).await.access).await;

    let silent = i
        .sign_in(&[("invitation", &named), ("prompt", "none")])
        .await;
    i.assert_nothing(&i.redeem(&silent.code()).await.access)
        .await;
    assert_eq!(i.stored(invite.id).await.use_count, 0);

    // One for whoever holds it is accepted here as in an open installation.
    let shared = i.invite(Some(DATA), None).await;
    let code = i.sign_in(&[("invite", &shared.code)]).await.code();
    i.assert_accepted(&i.redeem(&code).await.access, &shared, Some(DATA))
        .await;
    assert_eq!(i.stored(shared.id).await.use_count, 0);
}

on_stores!(
    an_invite_confirmed_elsewhere,
    an_invite_confirmed_elsewhere_on_sqlite,
    an_invite_confirmed_elsewhere_on_postgres
);

/// A revoked invite is accepted by nobody any more; what was accepted before
/// is still read and recovered by a new sign-in until the retention ends,
/// and then neither brings it back. A registration that spent the last use
/// is accepted without another.
/// Bug prevented: a place lost because the answer was, and data recreated
/// after it was dropped.
async fn an_ended_invite(i: Installation) {
    i.agreed().await;
    let invite = i.invite(Some(DATA), None).await;
    let unaccepted = i.invite(Some(DATA), None).await;
    let named = [("invite", invite.code.as_str())];
    let issued = i.redeem(&i.sign_in(&named).await.code()).await;
    for id in [invite.id, unaccepted.id] {
        i.storage().revoke_invite(id, audit()).await.unwrap();
    }
    i.assert_accepted(&issued.access, &invite, Some(DATA)).await;
    let again = i.redeem(&i.sign_in(&named).await.code()).await;
    i.assert_accepted(&again.access, &invite, Some(DATA)).await;
    let late = i.sign_in(&[("invite", &unaccepted.code)]).await.code();
    i.assert_nothing(&i.redeem(&late).await.access).await;

    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24 * 365);
    i.storage().purge_invitation_results(later).await.unwrap();
    i.assert_nothing(&issued.access).await;
    let after = i.redeem(&i.sign_in(&named).await.code()).await;
    i.assert_nothing(&after.access).await;

    // Used up by the user's own registration a moment ago.
    let mut spent = i.invite(None, None).await;
    spent.id = InviteId::generate();
    spent.code = sid_core::models::generate_invite_code();
    spent.use_count = 1;
    let data = sid_core::models::ApplicationPayload::new(DATA.to_vec()).unwrap();
    let stored = i.storage();
    stored
        .create_invite_with_payload(&spent, &data, audit())
        .await
        .unwrap();
    let named = [("invite", spent.code.as_str())];
    let stranger = i.redeem(&i.sign_in(&named).await.code()).await;
    i.assert_nothing(&stranger.access).await;
    let redemption = InviteRedemption {
        profile_id: i.served.profile.id,
        credential_id: None,
        redeemed_at: jiff::Timestamp::now(),
    };
    assert!(
        stored
            .import_invite_redemption(spent.id, &redemption, audit())
            .await
            .unwrap()
    );
    let registered = i.redeem(&i.sign_in(&named).await.code()).await;
    i.assert_accepted(&registered.access, &spent, Some(DATA))
        .await;
    assert_eq!(i.stored(spent.id).await.use_count, 1);
}

on_stores!(
    an_ended_invite,
    an_ended_invite_on_sqlite,
    an_ended_invite_on_postgres
);

/// Only the token of a user's sign-in reads a result, and it does nothing
/// else at the enrollment API: a service's own token, a token for UserInfo
/// and a token of an ended sign-in read nothing, and the sign-in's token
/// lists no invites.
/// Bug prevented: an application reading every user's invitations with its
/// own credential, or a user's sign-in managing invites.
async fn the_credentials(i: Installation) {
    i.agreed().await;
    i.assign(|a| a.on_resource(i.resource.id)).await;
    let invite = i.invite(Some(DATA), None).await;
    let code = i.sign_in(&[("invite", &invite.code)]).await.code();
    let issued = i.redeem(&code).await;
    i.assert_accepted(&issued.access, &invite, Some(DATA)).await;

    let (status, body) = i.read(&i.machine_token().await).await;
    assert_eq!(status, 401, "{body}");
    let elsewhere = i.served.grant("openid email").await;
    let (status, body) = i.read(&elsewhere.access).await;
    assert_eq!(status, 401, "{body}");
    let (status, body) = i.get("/v1/admin/enrollment/invites", &issued.access).await;
    assert!([401, 403].contains(&status), "{status} {body}");

    i.storage()
        .delete_sessions_by_profile(
            i.served.profile.id,
            &SessionEnd::new(RevocationReason::UserRequested, "user"),
            audit(),
        )
        .await
        .unwrap();
    let (status, body) = i.read(&issued.access).await;
    assert_eq!(status, 401, "{body}");
}

on_stores!(
    the_credentials,
    the_credentials_on_sqlite,
    the_credentials_on_postgres
);

/// Attaching data takes the right to invite for that very application: the
/// right on the enrollment API alone, or on a neighbour of the same project,
/// is refused as an unknown application is. Data too long, or for no
/// application, is refused before anything is stored, and a repeated command
/// with other data is a conflict.
/// Bug prevented: one service planting data another application trusts.
async fn attaching_data(i: Installation) {
    i.assign(|a| a.on_resource(i.resource.id)).await;
    let token = i.machine_token().await;
    let with = |application: Option<ApplicationId>, data: Option<Vec<u8>>| CreateInviteRequest {
        max_uses: 1,
        application_id: application.map(Into::into),
        application_payload: data,
        ..Default::default()
    };
    let create = async |request: Request<CreateInviteRequest>| -> Result<InviteId, Status> {
        let created = i.enrollment.create_invite(request).await?.into_inner();
        Ok(created.id.unwrap().try_into().unwrap())
    };
    let refused = async |request| create(request).await.expect_err("refused").code();
    let own = Some(i.application);
    let data = || Some(DATA.to_vec());

    // The page alone needs no more than before.
    create(bearing(&token, with(own, None))).await.unwrap();
    let mut neighbour = common::test_client();
    neighbour.client_id = "neighbour".into();
    neighbour.org_id = None;
    common::store_client(i.storage(), &neighbour).await.unwrap();
    i.assign(|a| a.on_application(neighbour.application_id))
        .await;
    for application in [i.application, ApplicationId::generate()] {
        let denied = refused(bearing(&token, with(Some(application), data()))).await;
        assert_eq!(denied, Code::PermissionDenied);
    }

    i.assign(|a| a.on_application(i.application)).await;
    let longest = Some(vec![7; MAX_APPLICATION_PAYLOAD]);
    create(bearing(&token, with(own, longest))).await.unwrap();
    for invalid in [
        with(own, Some(vec![7; MAX_APPLICATION_PAYLOAD + 1])),
        with(None, data()),
    ] {
        let code = refused(bearing(&token, invalid)).await;
        assert_eq!(code, Code::InvalidArgument);
    }

    let command = |request: CreateInviteRequest| {
        let mut request = bearing(&token, request);
        common::name_command(
            request.metadata_mut(),
            "0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e",
        );
        request
    };
    let first = create(command(with(own, data()))).await.unwrap();
    let repeated = create(command(with(own, data()))).await.unwrap();
    assert_eq!(first, repeated);
    let other = create(command(with(own, Some(b"other".to_vec())))).await;
    assert!(other.is_err(), "{other:?}");
}

on_stores!(
    attaching_data,
    attaching_data_on_sqlite,
    attaching_data_on_postgres
);
