// SPDX-License-Identifier: AGPL-3.0-only
//! First-administrator claim: the claim is consumed with the installation
//! administrator assignment, once.
//!
//! Needs a backend holding no administrator yet (an isolated schema or a
//! fresh database): the scenario is the instance's first claim.

use super::{create_test_profile, test_audit};
use sid_core::models::{
    InstanceSecret, Profile, ProfileId, Role, RoleAssignment, RoleAssignmentPrincipal,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

async fn stored_profile(backend: &dyn StorageBackend, name: &str) -> Profile {
    let profile = create_test_profile(name);
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    backend.get_profile(profile.id).await.unwrap().unwrap()
}

/// The administrative account the installation prepared, prepared now when
/// it was not.
async fn prepared_work(backend: &dyn StorageBackend) -> ProfileId {
    backend
        .prepare_administrative_work(&empty_work(), test_audit())
        .await
        .unwrap()
}

/// A candidate for the installation's empty administrative account: a
/// Corporate Profile with no login.
fn empty_work() -> Profile {
    let mut work = Profile::new(None::<&str>);
    work.profile_type = sid_core::models::ProfileType::Corporate;
    work
}

/// A registration presenting `claim` that enrolls the login `name` for the
/// account `work`.
fn claim_registration(
    work: ProfileId,
    name: &str,
    claim: &[u8],
) -> sid_core::models::NewRegistration {
    let mut profile = empty_work();
    profile.id = work;
    profile.username = Some(name.to_string());
    sid_core::models::NewRegistration::new(
        profile,
        sid_core::models::SignupIdentifier::Username(name),
        None,
    )
    .unwrap()
    .claiming_instance(claim.to_vec())
}

/// Make `profile` an installation administrator as role administration
/// does: the built-in role, stored once, assigned across the installation.
async fn make_admin(backend: &dyn StorageBackend, profile: ProfileId) {
    match backend
        .create_role(&Role::installation_administrator(), test_audit())
        .await
    {
        Ok(()) | Err(sid_core::Error::Conflict(_)) => {}
        Err(e) => panic!("store the administrator role: {e}"),
    }
    backend
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(profile),
                Role::installation_administrator().id,
            )
            .on_installation(),
            test_audit(),
        )
        .await
        .unwrap();
}

/// Whether `profile` holds the installation administrator assignment.
async fn administers(backend: &dyn StorageBackend, profile: ProfileId) -> bool {
    backend
        .list_role_assignments_for_profile(profile)
        .await
        .unwrap()
        .iter()
        .any(RoleAssignment::administers_installation)
}

/// The instance never loses its last administrator to a closure request: an
/// administrator's request is stored only while another active or suspended
/// administrator remains, checked in the same write. Of two administrators
/// requesting at once, exactly one closes; a non-administrator is unaffected.
pub async fn test_last_administrator_cannot_request_closure(backend: &dyn StorageBackend) {
    use sid_core::models::{ClosureMode, ClosureRequest, ProfileStatus};
    let tag = Uuid::now_v7().simple().to_string();
    let admin = |name: &str| {
        let mut profile = create_test_profile(&format!("{name}_{tag}"));
        profile.status = ProfileStatus::Active;
        profile
    };
    let (a, b) = (admin("adm_a"), admin("adm_b"));
    for profile in [&a, &b] {
        backend.create_profile(profile, test_audit()).await.unwrap();
        make_admin(backend, profile.id).await;
    }
    let user = stored_profile(backend, &format!("plain_{tag}")).await;
    let request = |profile: &Profile| {
        let stored = profile.clone();
        let mut closing = stored;
        closing
            .transition_status(ProfileStatus::ClosureRequested)
            .unwrap();
        let req = ClosureRequest::new(profile.id, ClosureMode::Voluntary, profile.id)
            .with_grace_period_days(30);
        (closing, req)
    };
    let reread = |id| async move { backend.get_profile(id).await.unwrap().unwrap() };

    // A non-administrator closes whatever the administrators do.
    let (closing, req) = request(&user);
    assert!(
        backend
            .request_profile_closure(&closing, &req, test_audit())
            .await
            .unwrap()
    );

    // Two administrators at once: one closes, the other is the last one.
    let (a_closing, a_req) = request(&reread(a.id).await);
    let (b_closing, b_req) = request(&reread(b.id).await);
    let (ra, rb) = tokio::join!(
        backend.request_profile_closure(&a_closing, &a_req, test_audit()),
        backend.request_profile_closure(&b_closing, &b_req, test_audit()),
    );
    let refused = |r: &sid_core::Result<bool>| matches!(r, Err(sid_core::Error::InvalidState(_)));
    assert!(
        matches!((&ra, &rb), (Ok(true), _) | (_, Ok(true))) && (refused(&ra) ^ refused(&rb)),
        "exactly one administrator closes: {ra:?} {rb:?}"
    );
    let (closed, kept) = if matches!(ra, Ok(true)) {
        (a.id, b.id)
    } else {
        (b.id, a.id)
    };
    assert_eq!(reread(closed).await.status, ProfileStatus::ClosureRequested);
    assert_eq!(reread(kept).await.status, ProfileStatus::Active);
    assert!(
        backend.get_closure_request(kept).await.unwrap().is_none(),
        "the refused request was stored"
    );
}

/// The installation never loses its last administrator to a revocation:
/// removing an administrator assignment is refused while it is the only
/// one, and allowed once another administrator holds the role. Of two
/// administrators' assignments removed at once, exactly one goes. Deleting
/// the administrator role itself, which would take every assignment with
/// it, is refused while anyone holds it.
pub async fn test_last_administrator_assignment_is_kept(backend: &dyn StorageBackend) {
    let tag = Uuid::now_v7().simple().to_string();
    let a = stored_profile(backend, &format!("keep_a_{tag}")).await;
    let b = stored_profile(backend, &format!("keep_b_{tag}")).await;
    make_admin(backend, a.id).await;
    let assignment_of = |profile: ProfileId| async move {
        backend
            .list_role_assignments_for_profile(profile)
            .await
            .unwrap()
            .into_iter()
            .find(RoleAssignment::administers_installation)
            .unwrap()
            .id
    };
    let refused = |r: &sid_core::Result<()>| matches!(r, Err(sid_core::Error::InvalidState(_)));

    let only = assignment_of(a.id).await;
    let result = backend.delete_role_assignment(only, test_audit()).await;
    assert!(refused(&result), "{result:?}");
    assert!(administers(backend, a.id).await);
    let result = backend
        .delete_role(Role::installation_administrator().id, test_audit())
        .await;
    assert!(refused(&result), "{result:?}");
    assert!(administers(backend, a.id).await);

    make_admin(backend, b.id).await;
    let other = assignment_of(b.id).await;
    let (ra, rb) = tokio::join!(
        backend.delete_role_assignment(only, test_audit()),
        backend.delete_role_assignment(other, test_audit()),
    );
    assert!(
        (ra.is_ok() ^ rb.is_ok()) && (refused(&ra) ^ refused(&rb)),
        "exactly one administrator assignment goes: {ra:?} {rb:?}"
    );
    assert!(backend.admin_exists().await.unwrap());
    assert!(administers(backend, a.id).await ^ administers(backend, b.id).await);
    let result = backend
        .delete_role(Role::installation_administrator().id, test_audit())
        .await;
    assert!(refused(&result), "{result:?}");
    assert!(backend.admin_exists().await.unwrap());
}

/// An administrator closing their account administers nothing more: once A
/// requested closure (allowed while B is active), B's assignment is the last
/// usable one and cannot be removed, while A's still can. Removals and
/// closures racing each other leave one usable administrator.
pub async fn test_closing_administrator_is_not_counted(backend: &dyn StorageBackend) {
    use sid_core::models::{ClosureMode, ClosureRequest, ProfileStatus};
    let tag = Uuid::now_v7().simple().to_string();
    let active = |name: &str| {
        let mut profile = create_test_profile(&format!("{name}_{tag}"));
        profile.status = ProfileStatus::Active;
        profile
    };
    let (a, b) = (active("closing_a"), active("closing_b"));
    for profile in [&a, &b] {
        backend.create_profile(profile, test_audit()).await.unwrap();
        make_admin(backend, profile.id).await;
    }
    let assignment_of = |profile: ProfileId| async move {
        backend
            .list_role_assignments_for_profile(profile)
            .await
            .unwrap()
            .into_iter()
            .find(RoleAssignment::administers_installation)
            .unwrap()
            .id
    };
    let (a_assignment, b_assignment) = (assignment_of(a.id).await, assignment_of(b.id).await);

    let mut closing = backend.get_profile(a.id).await.unwrap().unwrap();
    closing
        .transition_status(ProfileStatus::ClosureRequested)
        .unwrap();
    let request =
        ClosureRequest::new(a.id, ClosureMode::Voluntary, a.id).with_grace_period_days(30);
    assert!(
        backend
            .request_profile_closure(&closing, &request, test_audit())
            .await
            .unwrap()
    );

    let result = backend
        .delete_role_assignment(b_assignment, test_audit())
        .await;
    assert!(
        matches!(result, Err(sid_core::Error::InvalidState(_))),
        "the closing administrator is not counted: {result:?}"
    );
    assert!(administers(backend, b.id).await);
    backend
        .delete_role_assignment(a_assignment, test_audit())
        .await
        .expect("the closing administrator's assignment can go");
    assert!(administers(backend, b.id).await);
}

/// A self-registration presenting the instance claim: while the installation
/// has no administrator it is the only registration that creates an
/// administrator, it enrolls the account the installation prepared and no
/// other, and it consumes the claim in the same transaction.
pub async fn test_registration_claims_instance(backend: &dyn StorageBackend) {
    use sid_core::models::{NewRegistration, PrincipalType};
    assert!(!backend.admin_exists().await.unwrap());
    let work = prepared_work(backend).await;
    let claim = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await
        .unwrap();
    let registration = |name: &str, presented: &[u8]| claim_registration(work, name, presented);
    let refused = |r: &sid_core::Result<()>| matches!(r, Err(sid_core::Error::InvalidState(_)));
    let stored = |name: &'static str| async move {
        backend
            .get_principal_by_value(PrincipalType::Username, name)
            .await
            .unwrap()
    };

    // Another value than the stored claim creates nothing, not even the name.
    let other = Uuid::now_v7().as_bytes().to_vec();
    let result = backend
        .register_profile(&registration("wrong_claim", &other), test_audit())
        .await;
    assert!(refused(&result), "{result:?}");
    assert!(stored("wrong_claim").await.is_none());
    assert_eq!(
        claim_stored(backend).await.as_deref(),
        Some(claim.as_slice())
    );

    // The claim enrolls the prepared account only: presented for another
    // account it creates nothing and stays.
    let result = backend
        .register_profile(
            &claim_registration(ProfileId::generate(), "other_account", &claim),
            test_audit(),
        )
        .await;
    assert!(refused(&result), "{result:?}");
    assert!(stored("other_account").await.is_none());
    assert_eq!(
        claim_stored(backend).await.as_deref(),
        Some(claim.as_slice())
    );

    // Two registrations racing on one claim: exactly one becomes administrator.
    let (a, b) = (
        registration("claim_a", &claim),
        registration("claim_b", &claim),
    );
    let (ra, rb) = tokio::join!(
        backend.register_profile(&a, test_audit()),
        backend.register_profile(&b, test_audit()),
    );
    assert!(ra.is_ok() ^ rb.is_ok(), "registrations: {ra:?} {rb:?}");
    let (winner, loser, lost) = if ra.is_ok() {
        (&a, "claim_b", rb)
    } else {
        (&b, "claim_a", ra)
    };
    assert!(refused(&lost), "{lost:?}");
    assert_eq!(winner.profile.id, work);
    assert!(administers(backend, work).await);
    assert!(backend.admin_exists().await.unwrap());
    assert!(
        stored(loser).await.is_none(),
        "the refused registration kept its name"
    );
    assert!(claim_stored(backend).await.is_none());

    // The consumed claim registers nothing more.
    let result = backend
        .register_profile(&registration("claim_late", &claim), test_audit())
        .await;
    assert!(refused(&result), "{result:?}");
    assert!(stored("claim_late").await.is_none());

    // A registration without a claim is an ordinary account.
    let plain = NewRegistration::new(
        create_test_profile("claim_plain"),
        sid_core::models::SignupIdentifier::Username("claim_plain"),
        None,
    )
    .unwrap();
    backend
        .register_profile(&plain, test_audit())
        .await
        .unwrap();
    assert!(!administers(backend, plain.profile.id).await);
}

/// A centrally managed installation consumes no local claim: adopting the
/// policy removes the stored claim, the database refuses to store one again
/// (an older replica that knows nothing of the policy fails loudly rather
/// than opening a claim), and the stale token creates no administrator
/// through the claim or a registration. The policy is never undone, and
/// ordinary registration is not trapped behind the missing administrator.
pub async fn test_central_management_refuses_local_claims(backend: &dyn StorageBackend) {
    use sid_core::models::{BootstrapPolicy, CentralAdoption, NewRegistration};
    assert!(!backend.admin_exists().await.unwrap());
    assert_eq!(
        backend.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::SelfManaged
    );
    let claim = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await
        .unwrap();

    assert_eq!(
        backend
            .adopt_central_management(test_audit())
            .await
            .unwrap(),
        CentralAdoption::Adopted
    );
    assert_eq!(
        backend.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::CentrallyManaged
    );
    assert!(claim_stored(backend).await.is_none());

    // An older replica writing a claim again is refused by the database,
    // and the stale token is refused on both paths.
    let rewritten = backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await;
    assert!(rewritten.is_err(), "{rewritten:?}");
    assert!(claim_stored(backend).await.is_none());
    // It prepares no administrative account either.
    let candidate = empty_work();
    let prepared = backend
        .prepare_administrative_work(&candidate, test_audit())
        .await;
    assert!(
        matches!(prepared, Err(sid_core::Error::InvalidState(_))),
        "{prepared:?}"
    );
    assert!(backend.get_profile(candidate.id).await.unwrap().is_none());
    let registration = NewRegistration::new(
        create_test_profile("central_registrant"),
        sid_core::models::SignupIdentifier::Username("central_registrant"),
        None,
    )
    .unwrap()
    .claiming_instance(claim.clone());
    let result = backend.register_profile(&registration, test_audit()).await;
    assert!(
        matches!(result, Err(sid_core::Error::InvalidState(_))),
        "{result:?}"
    );
    assert!(!backend.admin_exists().await.unwrap());

    // Ordinary registration is available without a local administrator.
    let plain = NewRegistration::new(
        create_test_profile("central_plain"),
        sid_core::models::SignupIdentifier::Username("central_plain"),
        None,
    )
    .unwrap();
    backend
        .register_profile(&plain, test_audit())
        .await
        .unwrap();

    // Adopting again changes nothing, also once a provisioned
    // administrator exists.
    let provisioned = stored_profile(backend, "central_admin").await;
    make_admin(backend, provisioned.id).await;
    assert_eq!(
        backend
            .adopt_central_management(test_audit())
            .await
            .unwrap(),
        CentralAdoption::AlreadyCentral
    );
    assert_eq!(
        backend.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::CentrallyManaged
    );
}

/// A claimed self-managed installation is not made centrally managed: the
/// adoption is refused and changes nothing.
pub async fn test_claimed_installation_stays_self_managed(backend: &dyn StorageBackend) {
    use sid_core::models::{BootstrapPolicy, CentralAdoption};
    let claim = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await
        .unwrap();
    let work = prepared_work(backend).await;
    backend
        .register_profile(
            &claim_registration(work, "self_owner", &claim),
            test_audit(),
        )
        .await
        .unwrap();
    assert_eq!(
        backend
            .adopt_central_management(test_audit())
            .await
            .unwrap(),
        CentralAdoption::LocalAdministrator
    );
    assert_eq!(
        backend.bootstrap_policy().await.unwrap(),
        BootstrapPolicy::SelfManaged
    );
}

/// An adoption racing a claim: exactly one takes effect. Either the
/// installation becomes centrally managed with no administrator, or the
/// claimer becomes administrator and the installation stays self-managed.
pub async fn test_adoption_races_claim(backend: &dyn StorageBackend) {
    use sid_core::models::{BootstrapPolicy, CentralAdoption};
    let claim = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await
        .unwrap();
    let work = prepared_work(backend).await;
    let claimer = claim_registration(work, "racing_claimer", &claim);
    let (adopted, claimed) = tokio::join!(
        backend.adopt_central_management(test_audit()),
        backend.register_profile(&claimer, test_audit()),
    );
    let claimed = match claimed {
        Ok(()) => true,
        Err(sid_core::Error::InvalidState(_)) => false,
        Err(e) => panic!("the racing claim: {e}"),
    };
    let adopted = adopted.unwrap();
    let policy = backend.bootstrap_policy().await.unwrap();
    let admin = backend.admin_exists().await.unwrap();
    match (adopted, claimed) {
        (CentralAdoption::Adopted, false) => {
            assert_eq!(policy, BootstrapPolicy::CentrallyManaged);
            assert!(!admin);
        }
        (CentralAdoption::LocalAdministrator, true) => {
            assert_eq!(policy, BootstrapPolicy::SelfManaged);
            assert!(admin);
        }
        other => panic!("both or neither took effect: {other:?}"),
    }
    assert!(claim_stored(backend).await.is_none());
}

/// The claim leaves its result with the installation: the profile it made
/// the administrative account. It is recorded once, by the claim that won,
/// and nothing afterwards changes it: not another administrator being
/// assigned, not the first one's assignment being revoked, not the removal
/// of that profile. An installation that lost its last administrator this
/// way is still a claimed one: a claim stored again grants nothing.
pub async fn test_claim_records_the_administrative_work(backend: &dyn StorageBackend) {
    use sid_core::models::AdministrativeWork;
    assert!(!backend.admin_exists().await.unwrap());
    assert_eq!(backend.administrative_work().await.unwrap(), None);

    // The installation prepares one account: concurrent preparations agree
    // on it, and a later one changes nothing.
    let (ca, cb) = (empty_work(), empty_work());
    let (pa, pb) = tokio::join!(
        backend.prepare_administrative_work(&ca, test_audit()),
        backend.prepare_administrative_work(&cb, test_audit()),
    );
    let work = pa.unwrap();
    assert_eq!(pb.unwrap(), work);
    assert_eq!(prepared_work(backend).await, work);
    // The candidate that lost is not stored.
    let lost = if work == ca.id { cb.id } else { ca.id };
    assert!(backend.get_profile(lost).await.unwrap().is_none());
    let prepared = Some(AdministrativeWork {
        profile: work,
        claimed: false,
        holder: None,
    });
    let claimed = Some(AdministrativeWork {
        profile: work,
        claimed: true,
        holder: None,
    });
    assert_eq!(backend.administrative_work().await.unwrap(), prepared);
    // The prepared account is a stored profile with no login and no right.
    let empty = backend.get_profile(work).await.unwrap().unwrap();
    assert_eq!(empty.username, None);
    assert_eq!(empty.profile_type, sid_core::models::ProfileType::Corporate);
    assert!(!administers(backend, work).await);

    let claim = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
        .await
        .unwrap();

    // A refused claim completes nothing.
    let other = Uuid::now_v7().as_bytes().to_vec();
    let refused = backend
        .register_profile(
            &claim_registration(work, "work_stranger", &other),
            test_audit(),
        )
        .await;
    assert!(
        matches!(refused, Err(sid_core::Error::InvalidState(_))),
        "{refused:?}"
    );
    assert_eq!(backend.administrative_work().await.unwrap(), prepared);

    // Of two registrations racing, one enrolls the prepared account: its
    // identifier is the one prepared before the claim.
    let (a, b) = (
        claim_registration(work, "work_a", &claim),
        claim_registration(work, "work_b", &claim),
    );
    let (ra, rb) = tokio::join!(
        backend.register_profile(&a, test_audit()),
        backend.register_profile(&b, test_audit()),
    );
    assert!(ra.is_ok() ^ rb.is_ok(), "claims: {ra:?} {rb:?}");
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);
    assert!(administers(backend, work).await);
    // The claim names no end for the right it gives: only a revocation
    // takes it.
    let given = backend
        .list_role_assignments_for_profile(work)
        .await
        .unwrap();
    assert!(!given.is_empty());
    assert!(given.iter().all(|a| a.expires_at.is_none()), "{given:?}");
    // A preparation after the claim answers the same account.
    assert_eq!(prepared_work(backend).await, work);

    // An ordinary registration afterwards changes nothing.
    let plain = sid_core::models::NewRegistration::new(
        create_test_profile("work_plain"),
        sid_core::models::SignupIdentifier::Username("work_plain"),
        None,
    )
    .unwrap();
    backend
        .register_profile(&plain, test_audit())
        .await
        .unwrap();
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);

    // Another administrator is assigned and the first assignment revoked:
    // the recorded account is the same.
    let second = stored_profile(backend, "work_second").await.id;
    make_admin(backend, second).await;
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);
    let first = backend
        .list_role_assignments_for_profile(work)
        .await
        .unwrap()
        .into_iter()
        .find(RoleAssignment::administers_installation)
        .unwrap()
        .id;
    backend
        .delete_role_assignment(first, test_audit())
        .await
        .unwrap();
    assert!(!administers(backend, work).await);
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);

    // The profile itself is removed: the record stays, naming it.
    backend.delete_profile(work, test_audit()).await.unwrap();
    assert!(backend.get_profile(work).await.unwrap().is_none());
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);

    // The installation loses its last administrator by the same removal:
    // it is still a claimed one, and a claim stored again enrolls nothing.
    backend.delete_profile(second, test_audit()).await.unwrap();
    assert!(!backend.admin_exists().await.unwrap());
    let late = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &late, test_audit())
        .await
        .unwrap();
    let again = backend
        .register_profile(&claim_registration(work, "work_late", &late), test_audit())
        .await;
    assert!(
        matches!(again, Err(sid_core::Error::InvalidState(_))),
        "{again:?}"
    );
    assert!(backend.get_profile(work).await.unwrap().is_none());
    assert!(!backend.admin_exists().await.unwrap());
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);

    // A restored store takes the same record once; another account, or the
    // claim undone, is refused.
    assert!(
        !backend
            .import_administrative_work(
                AdministrativeWork {
                    profile: work,
                    claimed: true,
                    holder: None,
                },
                test_audit(),
            )
            .await
            .unwrap()
    );
    for conflicting in [
        AdministrativeWork {
            profile: ProfileId::generate(),
            claimed: true,
            holder: None,
        },
        AdministrativeWork {
            profile: work,
            claimed: false,
            holder: None,
        },
        // The same account recorded as another administrator's Work.
        AdministrativeWork {
            profile: work,
            claimed: true,
            holder: Some(ProfileId::generate()),
        },
    ] {
        let result = backend
            .import_administrative_work(conflicting, test_audit())
            .await;
        assert!(
            matches!(result, Err(sid_core::Error::Conflict(_))),
            "{conflicting:?}: {result:?}"
        );
    }
    assert_eq!(backend.administrative_work().await.unwrap(), claimed);
}

/// A centrally managed installation creates its one administrative Work for
/// the administrator who takes the step: concurrent steps by two
/// administrators agree on one Work and its holder, the losing candidate is
/// not stored, the Work is an empty Corporate Profile administering the
/// installation, and a repeat answers the same Work without granting again
/// an administration revoked since. A self-managed installation refuses the
/// step: its Work is prepared for its claim. Bugs prevented: a second Work
/// per installation, another administrator taking over the first one's
/// unfinished Work, and a revoked administration restored by a retry.
pub async fn test_central_installation_creates_its_work_once(backend: &dyn StorageBackend) {
    use sid_core::models::AdministrativeWork;
    // Self-managed: the step is refused and nothing is recorded.
    let refused = backend
        .create_installation_work(&empty_work(), ProfileId::generate(), test_audit())
        .await;
    assert!(
        matches!(refused, Err(sid_core::Error::InvalidState(_))),
        "{refused:?}"
    );
    assert_eq!(backend.administrative_work().await.unwrap(), None);

    backend
        .adopt_central_management(test_audit())
        .await
        .unwrap();
    // Two administrators of the site, as its creation and a later grant
    // made them.
    let first = stored_profile(backend, "central_first").await.id;
    let second = stored_profile(backend, "central_second").await.id;
    make_admin(backend, first).await;
    make_admin(backend, second).await;
    let (ca, cb) = (empty_work(), empty_work());
    let (ra, rb) = tokio::join!(
        backend.create_installation_work(&ca, first, test_audit()),
        backend.create_installation_work(&cb, second, test_audit()),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(ra, rb, "both steps answer the one Work");
    let (won, lost) = if ra.profile == ca.id {
        (first, cb.id)
    } else {
        (second, ca.id)
    };
    assert_eq!(
        ra,
        AdministrativeWork {
            profile: ra.profile,
            claimed: false,
            holder: Some(won),
        }
    );
    assert!(backend.get_profile(lost).await.unwrap().is_none());
    assert_eq!(backend.administrative_work().await.unwrap(), Some(ra));
    let work = backend.get_profile(ra.profile).await.unwrap().unwrap();
    assert_eq!(work.username, None);
    assert_eq!(work.profile_type, sid_core::models::ProfileType::Corporate);
    assert!(administers(backend, ra.profile).await);

    // Its administration revoked, a repeat by the other administrator
    // answers the same Work and grants nothing again.
    let granted = backend
        .list_role_assignments_for_profile(ra.profile)
        .await
        .unwrap()
        .into_iter()
        .find(RoleAssignment::administers_installation)
        .unwrap()
        .id;
    backend
        .delete_role_assignment(granted, test_audit())
        .await
        .unwrap();
    let again = backend
        .create_installation_work(
            &empty_work(),
            if won == first { second } else { first },
            test_audit(),
        )
        .await
        .unwrap();
    assert_eq!(again, ra);
    assert!(!administers(backend, ra.profile).await);
    // A preparation answers the recorded Work and changes nothing.
    assert_eq!(prepared_work(backend).await, ra.profile);
    assert_eq!(backend.administrative_work().await.unwrap(), Some(ra));
}

/// An installation that prepared its Work for a claim and was then adopted
/// by central management before anyone claimed it: the step takes that same
/// prepared Work for its administrator, keeping its identifier, records the
/// holder and grants it the installation administration. Bug prevented: an
/// adopted installation whose prepared Work could be neither claimed (the
/// claim is gone) nor created by the step.
pub async fn test_an_adopted_installation_takes_its_prepared_work(backend: &dyn StorageBackend) {
    use sid_core::models::AdministrativeWork;
    let prepared = prepared_work(backend).await;
    backend
        .adopt_central_management(test_audit())
        .await
        .unwrap();
    let holder = stored_profile(backend, "adopted_holder").await.id;
    make_admin(backend, holder).await;

    let work = backend
        .create_installation_work(&empty_work(), holder, test_audit())
        .await
        .unwrap();
    assert_eq!(
        work,
        AdministrativeWork {
            profile: prepared,
            claimed: false,
            holder: Some(holder),
        }
    );
    assert_eq!(backend.administrative_work().await.unwrap(), Some(work));
    assert!(administers(backend, prepared).await);
    // A repeat by another administrator answers the same Work.
    assert_eq!(
        backend
            .create_installation_work(&empty_work(), ProfileId::generate(), test_audit())
            .await
            .unwrap(),
        work
    );
}

/// The installation's Work created by the step holds no sign-in until its
/// holder enrolls one, so it administers nothing yet for the last-
/// administrator guard: its only administrator cannot remove their own
/// assignment on its strength. Bug prevented: the site left administered
/// only by an account nobody can sign in to, its holder unable to reopen
/// the enrollment without administrator rights.
pub async fn test_an_unenrolled_work_is_no_last_administrator(backend: &dyn StorageBackend) {
    backend
        .adopt_central_management(test_audit())
        .await
        .unwrap();
    let creator = stored_profile(backend, "central_creator").await.id;
    make_admin(backend, creator).await;
    let work = backend
        .create_installation_work(&empty_work(), creator, test_audit())
        .await
        .unwrap();
    assert!(administers(backend, work.profile).await);

    let own = backend
        .list_role_assignments_for_profile(creator)
        .await
        .unwrap()
        .into_iter()
        .find(RoleAssignment::administers_installation)
        .unwrap()
        .id;
    let refused = backend.delete_role_assignment(own, test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::InvalidState(_))),
        "{refused:?}"
    );
    assert!(administers(backend, creator).await);
}

/// A store restored from a snapshot keeps the prepared account: the
/// identifier taken before the claim is the one the claim enrolls after the
/// restore, and a snapshot taken after the claim completes it.
pub async fn test_restore_keeps_the_prepared_work(backend: &dyn StorageBackend) {
    use sid_core::models::AdministrativeWork;
    assert_eq!(backend.administrative_work().await.unwrap(), None);
    let work = ProfileId::generate();
    let prepared = AdministrativeWork {
        profile: work,
        claimed: false,
        holder: None,
    };
    assert!(
        backend
            .import_administrative_work(prepared, test_audit())
            .await
            .unwrap()
    );
    // A preparation after the restore answers the restored account.
    assert_eq!(prepared_work(backend).await, work);
    assert_eq!(backend.administrative_work().await.unwrap(), Some(prepared));
    // A later snapshot of the same installation, taken after its claim.
    let claimed = AdministrativeWork {
        profile: work,
        claimed: true,
        holder: None,
    };
    assert!(
        backend
            .import_administrative_work(claimed, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.administrative_work().await.unwrap(), Some(claimed));
}

async fn claim_stored(backend: &dyn StorageBackend) -> Option<Vec<u8>> {
    backend
        .get_instance_secret(InstanceSecret::AdminClaim)
        .await
        .unwrap()
}

/// The claim makes exactly one administrator: a wrong value or a Profile
/// that is not stored changes nothing, two claimers racing yield one
/// administrator, and a claim stored beside an administrator grants nothing
/// and is removed.
pub async fn test_admin_claim_consumed_once(backend: &dyn StorageBackend) {
    assert!(!backend.admin_exists().await.unwrap());
    let claim = Uuid::now_v7().as_bytes().to_vec();
    assert!(
        backend
            .insert_instance_secret(InstanceSecret::AdminClaim, &claim, test_audit())
            .await
            .unwrap()
    );

    let refused = |r: &sid_core::Result<()>| matches!(r, Err(sid_core::Error::InvalidState(_)));

    // A claim presented before the installation prepared its account
    // enrolls nothing and stays.
    let early = backend
        .register_profile(
            &claim_registration(ProfileId::generate(), "claimer_early", &claim),
            test_audit(),
        )
        .await;
    assert!(refused(&early), "{early:?}");
    let work = prepared_work(backend).await;

    // Another value than the stored claim changes nothing.
    let other = Uuid::now_v7().as_bytes().to_vec();
    let wrong = backend
        .register_profile(&claim_registration(work, "stranger", &other), test_audit())
        .await;
    assert!(refused(&wrong), "{wrong:?}");
    assert_eq!(
        claim_stored(backend).await.as_deref(),
        Some(claim.as_slice())
    );
    assert!(!backend.admin_exists().await.unwrap());

    // Two claimers racing: exactly one enrolls the account.
    let (a, b) = (
        claim_registration(work, "claimer_a", &claim),
        claim_registration(work, "claimer_b", &claim),
    );
    let (ra, rb) = tokio::join!(
        backend.register_profile(&a, test_audit()),
        backend.register_profile(&b, test_audit()),
    );
    assert!(ra.is_ok() ^ rb.is_ok(), "claims: {ra:?} {rb:?}");
    let lost = if ra.is_ok() { rb } else { ra };
    assert!(refused(&lost), "{lost:?}");
    assert!(administers(backend, work).await);
    assert!(backend.admin_exists().await.unwrap());
    assert!(claim_stored(backend).await.is_none());

    // A claim stored beside an administrator enrolls nothing.
    let late = Uuid::now_v7().as_bytes().to_vec();
    backend
        .insert_instance_secret(InstanceSecret::AdminClaim, &late, test_audit())
        .await
        .unwrap();
    let again = backend
        .register_profile(&claim_registration(work, "claimer_c", &late), test_audit())
        .await;
    assert!(refused(&again), "{again:?}");
    assert!(
        backend
            .get_principal_by_value(sid_core::models::PrincipalType::Username, "claimer_c")
            .await
            .unwrap()
            .is_none()
    );
}
