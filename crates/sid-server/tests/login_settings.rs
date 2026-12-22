// SPDX-License-Identifier: AGPL-3.0-only
//! The login settings an administrator reads and changes through
//! RealmService: which incoming external identities the organization admits.
//! The two admissions are independent, off until set, and the settings this
//! build does not serve are neither reported nor accepted.

mod common;

use common::mock_storage::MockStorage;
use common::{issue_admin_token, issue_token, test_jwt, test_key_manager, test_revocation};
use sid_core::models::{Profile, ProfileId};
use sid_infra::grpc_error::extract_error_info;
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::admin::realm_service_server::RealmService;
use sid_proto::sid::v1::admin::{
    AdmittedSourceOrganizations, GetLoginSettingsRequest, LoginSettings, RequiredAction,
    UpdateLoginSettingsRequest,
};
use sid_server::grpc::realm_service::RealmServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request};

fn services() -> (RealmServiceImpl, Arc<MockStorage>) {
    let storage = Arc::new(MockStorage::new());
    let svc = RealmServiceImpl::new(
        storage.clone(),
        test_jwt().shared_verifier(),
        test_revocation(),
        test_key_manager(),
        common::test_web_settings(storage.clone()),
    );
    (svc, storage)
}

/// `msg` from the bearer of `token`; with `key`, named as that command.
fn from<T>(msg: T, token: &str, key: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    match key {
        Some(key) => common::name_command(req.metadata_mut(), key),
        None => common::name_new_command(req.metadata_mut()),
    }
    req
}

fn admin_token() -> String {
    issue_admin_token(&test_jwt(), ProfileId::generate())
}

async fn read(svc: &RealmServiceImpl, token: &str) -> LoginSettings {
    svc.get_login_settings(from(GetLoginSettingsRequest {}, token, None))
        .await
        .unwrap()
        .into_inner()
}

/// The two admissions as answered after `revision` changes of them, with no
/// source organization named and the status policy never changed: a list
/// in its time from the issuer, the authorities above on what is held.
fn admissions(personal: bool, corporate: bool, revision: u64) -> LoginSettings {
    use sid_proto::sid::v1::admin::{OfflineStatusLimits, StatusPolicy, StatusRequirement};
    LoginSettings {
        allow_personal_profiles: personal,
        allow_foreign_corporate_profiles: corporate,
        revision,
        status_policy: Some(StatusPolicy {
            issuer: Some(StatusRequirement { offline: None }),
            authorities: Some(StatusRequirement {
                offline: Some(OfflineStatusLimits {
                    missing: true,
                    max_stale_seconds: None,
                }),
            }),
        }),
        ..Default::default()
    }
}

/// A change replacing the admitted source organizations with `sources`,
/// decided on the settings at `revision`.
fn replace_sources(
    sources: &[sid_core::models::OrgId],
    revision: u64,
) -> UpdateLoginSettingsRequest {
    UpdateLoginSettingsRequest {
        admitted_source_organizations: Some(AdmittedSourceOrganizations {
            organizations: sources.iter().map(|id| (*id).into()).collect(),
        }),
        expected_revision: revision,
        ..Default::default()
    }
}

// Nothing is admitted until an administrator says so, each admission is
// changed on its own and keeps the other, and all four combinations are
// reachable. A setting this build does not serve is absent in every answer,
// never a `false` that reads as stored. Bug prevented: one toggle resetting
// or implying the other, or a fresh installation admitting external
// identities.
#[tokio::test]
async fn each_admission_is_changed_on_its_own() {
    let (svc, storage) = services();
    let token = admin_token();
    assert_eq!(read(&svc, &token).await, admissions(false, false, 0));
    assert_eq!(storage.login_settings().await.unwrap(), None);

    let change = |personal: Option<bool>, corporate: Option<bool>, revision: u64| {
        UpdateLoginSettingsRequest {
            allow_personal_profiles: personal,
            allow_foreign_corporate_profiles: corporate,
            expected_revision: revision,
            ..Default::default()
        }
    };
    let mut revision = 0;
    for (personal, corporate, expected) in [
        (None, Some(true), admissions(false, true, 1)),
        (Some(true), None, admissions(true, true, 2)),
        (None, Some(false), admissions(true, false, 3)),
        (Some(false), None, admissions(false, false, 4)),
        // Nothing named: nothing changes, and the revision stays.
        (None, None, admissions(false, false, 4)),
        // A switch set to the value it has: the same.
        (Some(false), None, admissions(false, false, 4)),
    ] {
        let answered = svc
            .update_login_settings(from(change(personal, corporate, revision), &token, None))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(answered, expected);
        assert_eq!(answered.self_registration, None);
        assert_eq!(read(&svc, &token).await, expected);
        revision = answered.revision;
    }
}

// The admitted source organizations are read as stored and replaced whole:
// an organization left out is no longer admitted, a present empty list
// admits none, and a change that names no list keeps it. Each change of the
// list is one revision; the switches keep their values. Bug prevented: a
// list that only grows, a removal that needs the other organizations sent
// again and loses them, or a toggle change wiping the list.
#[tokio::test]
async fn the_admitted_source_organizations_are_replaced_whole() {
    use sid_core::models::OrgId;
    let (svc, storage) = services();
    let token = admin_token();
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let listed = |answer: &LoginSettings| -> Vec<sid_ids_proto::OrgId> {
        answer.admitted_source_organizations.clone()
    };

    // Named in any order and twice: answered in id order, each once.
    let answered = svc
        .update_login_settings(from(
            replace_sources(&[second, first, second], 0),
            &token,
            None,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed(&answered), vec![first.into(), second.into()]);
    assert_eq!(answered.revision, 1);
    // Naming organizations turns no switch on.
    assert!(!answered.allow_foreign_corporate_profiles);

    // A switch change keeps the list.
    let answered = svc
        .update_login_settings(from(
            UpdateLoginSettingsRequest {
                allow_foreign_corporate_profiles: Some(true),
                expected_revision: 1,
                ..Default::default()
            },
            &token,
            None,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed(&answered), vec![first.into(), second.into()]);
    assert_eq!(answered.revision, 2);

    // One organization is left out: only it is no longer admitted.
    let answered = svc
        .update_login_settings(from(replace_sources(&[second], 2), &token, None))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed(&answered), vec![second.into()]);
    assert_eq!(answered.revision, 3);
    let stored = storage.login_settings().await.unwrap().unwrap();
    assert!(stored.admits_corporate_of(second));
    assert!(!stored.admits_corporate_of(first));

    // The same list again changes nothing.
    let answered = svc
        .update_login_settings(from(replace_sources(&[second], 3), &token, None))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(answered.revision, 3);

    // A present empty list admits nobody, with the switch still on.
    let answered = svc
        .update_login_settings(from(replace_sources(&[], 3), &token, None))
        .await
        .unwrap()
        .into_inner();
    assert!(listed(&answered).is_empty());
    assert!(answered.allow_foreign_corporate_profiles);
    assert_eq!(answered.revision, 4);
    assert_eq!(read(&svc, &token).await, answered);
}

// Two administrators open the settings at one revision. The second removes
// organization A; the first, still showing A, saves the list it reviewed. That
// change was decided on settings that no longer stand: it is refused with
// nothing changed, and A stays out until an administrator who sees its
// removal admits it again. A change at the current revision then lands.
// Bug prevented: a stale page silently readmitting an organization another
// administrator removed.
#[tokio::test]
async fn a_change_decided_on_an_earlier_revision_is_refused() {
    use sid_core::models::OrgId;
    let (svc, storage) = services();
    let (first_admin, second_admin) = (admin_token(), admin_token());
    let (a, b) = (OrgId::generate(), OrgId::generate());

    let opened = svc
        .update_login_settings(from(
            UpdateLoginSettingsRequest {
                allow_foreign_corporate_profiles: Some(true),
                admitted_source_organizations: Some(AdmittedSourceOrganizations {
                    organizations: vec![a.into(), b.into()],
                }),
                ..Default::default()
            },
            &first_admin,
            None,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(opened.revision, 1);

    let removed = svc
        .update_login_settings(from(
            replace_sources(&[b], opened.revision),
            &second_admin,
            None,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(removed.revision, 2);

    // The first administrator's page still lists A, and also turns Personal
    // on: neither part lands.
    let stale = svc
        .update_login_settings(from(
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                ..replace_sources(&[a, b], opened.revision)
            },
            &first_admin,
            None,
        ))
        .await
        .expect_err("a change decided on an earlier revision was applied");
    assert_eq!(stale.code(), Code::Aborted, "{stale:?}");
    assert_eq!(
        extract_error_info(&stale).expect("ErrorInfo").0,
        "CONCURRENT_MODIFICATION"
    );
    let stored = storage.login_settings().await.unwrap().unwrap();
    assert!(!stored.admits_corporate_of(a));
    assert!(stored.admits_corporate_of(b));
    assert!(!stored.allow_personal_profiles);
    assert_eq!(read(&svc, &first_admin).await, removed);

    // A revision ahead of the stored one names no settings either.
    let ahead = svc
        .update_login_settings(from(replace_sources(&[b], 7), &first_admin, None))
        .await
        .expect_err("a change at a revision never stored was applied");
    assert_eq!(ahead.code(), Code::Aborted, "{ahead:?}");

    // Read again, the change is decided on what stands and lands.
    let reviewed = svc
        .update_login_settings(from(
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                ..replace_sources(&[b], removed.revision)
            },
            &first_admin,
            None,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reviewed.revision, 3);
    assert!(reviewed.allow_personal_profiles);
    assert_eq!(reviewed.admitted_source_organizations, vec![b.into()]);
}

// A list naming something that is no organization id, or more organizations
// than the settings hold, is refused before anything is changed, the switch
// sent with it included. Bug prevented: a half-applied change, or a stored
// list no reader can decode.
#[tokio::test]
async fn an_invalid_source_list_is_refused_and_changes_nothing() {
    use sid_core::models::{MAX_ADMITTED_SOURCES, OrgId};
    let (svc, storage) = services();
    let token = admin_token();
    let with_switch = |list: AdmittedSourceOrganizations| UpdateLoginSettingsRequest {
        allow_foreign_corporate_profiles: Some(true),
        admitted_source_organizations: Some(list),
        ..Default::default()
    };
    let malformed = AdmittedSourceOrganizations {
        organizations: vec![sid_ids_proto::OrgId { value: vec![7; 15] }],
    };
    let too_many = AdmittedSourceOrganizations {
        organizations: (0..=MAX_ADMITTED_SOURCES)
            .map(|_| OrgId::generate().into())
            .collect(),
    };
    for list in [malformed, too_many] {
        let refused = svc
            .update_login_settings(from(with_switch(list), &token, None))
            .await
            .expect_err("an invalid list was accepted");
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    }
    assert_eq!(storage.login_settings().await.unwrap(), None);
}

// A change naming a setting this build does not serve is refused whole:
// the admission sent with it is not applied either. Bug prevented: a page
// saving every toggle at once and silently losing, or half-applying, the
// ones the server ignores.
#[tokio::test]
async fn an_unserved_setting_is_refused_and_changes_nothing() {
    let (svc, storage) = services();
    let token = admin_token();
    let with_admission = |unserved: UpdateLoginSettingsRequest| UpdateLoginSettingsRequest {
        allow_personal_profiles: Some(true),
        ..unserved
    };
    for unserved in [
        UpdateLoginSettingsRequest {
            self_registration: Some(true),
            ..Default::default()
        },
        UpdateLoginSettingsRequest {
            identity_first_login: Some(false),
            ..Default::default()
        },
        UpdateLoginSettingsRequest {
            default_roles: vec!["member".into()],
            ..Default::default()
        },
        UpdateLoginSettingsRequest {
            required_actions: vec![RequiredAction::VerifyEmail as i32],
            ..Default::default()
        },
    ] {
        let refused = svc
            .update_login_settings(from(with_admission(unserved), &token, None))
            .await
            .expect_err("an unserved setting was accepted");
        assert_eq!(refused.code(), Code::Unimplemented, "{refused:?}");
        assert_eq!(
            extract_error_info(&refused).expect("ErrorInfo").0,
            "FEATURE_NOT_AVAILABLE"
        );
    }
    assert_eq!(storage.login_settings().await.unwrap(), None);
}

// Only an administrator reads or changes the admissions: no token, an
// invalid one and a signed-in user without the role are refused, and
// nothing is stored. Bug prevented: any signed-in user opening the
// organization to external identities.
#[tokio::test]
async fn only_an_administrator_reads_or_changes_them() {
    let (svc, storage) = services();
    let open = || UpdateLoginSettingsRequest {
        allow_personal_profiles: Some(true),
        allow_foreign_corporate_profiles: Some(true),
        ..Default::default()
    };

    let unsigned = svc
        .update_login_settings(Request::new(open()))
        .await
        .expect_err("no token");
    assert_eq!(unsigned.code(), Code::Unauthenticated);
    let forged = svc
        .update_login_settings(from(open(), "x", None))
        .await
        .expect_err("invalid token");
    assert_eq!(forged.code(), Code::Unauthenticated);

    let user = issue_token(
        &test_jwt(),
        &Profile::new(Some("mallory")),
        &["openid".to_string()],
    );
    let denied = svc
        .update_login_settings(from(open(), &user, None))
        .await
        .expect_err("not an administrator");
    assert_eq!(denied.code(), Code::PermissionDenied);
    let denied = svc
        .get_login_settings(from(GetLoginSettingsRequest {}, &user, None))
        .await
        .expect_err("not an administrator");
    assert_eq!(denied.code(), Code::PermissionDenied);

    assert_eq!(storage.login_settings().await.unwrap(), None);
}

// A change whose answer was lost is repeated under its key: it answers what
// it answered first and is not applied over a later change. The same key
// for another change is refused. Bug prevented: a retried "turn Personal
// on" silently undoing an administrator's later "turn it off".
#[tokio::test]
async fn a_repeated_change_answers_its_first_result() {
    let (svc, _) = services();
    let token = admin_token();
    let personal = |on: bool, revision: u64| UpdateLoginSettingsRequest {
        allow_personal_profiles: Some(on),
        expected_revision: revision,
        ..Default::default()
    };
    let first = svc
        .update_login_settings(from(personal(true, 0), &token, Some("turn-on")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first, admissions(true, false, 1));

    svc.update_login_settings(from(personal(false, 1), &token, Some("turn-off")))
        .await
        .unwrap();

    // Repeated after the later change: its recorded result, not a refusal
    // of a revision that has moved on.
    let repeated = svc
        .update_login_settings(from(personal(true, 0), &token, Some("turn-on")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(repeated, first);
    assert_eq!(read(&svc, &token).await, admissions(false, false, 2));

    let reused = svc
        .update_login_settings(from(personal(false, 0), &token, Some("turn-on")))
        .await
        .expect_err("a key reused for another change");
    assert_eq!(reused.code(), Code::AlreadyExists);
    assert_eq!(
        extract_error_info(&reused).expect("ErrorInfo").0,
        "OPERATION_KEY_CONFLICT"
    );
}
