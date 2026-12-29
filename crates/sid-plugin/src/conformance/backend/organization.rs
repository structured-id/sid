// SPDX-License-Identifier: AGPL-3.0-only
//! The installation organization and the clients that belong to it.
//!
//! Needs a backend of its own (an isolated schema or a fresh database): it
//! is about the installation's single organization and assigns every
//! client without one.

use super::application::store_client;
use super::{create_test_oauth2_client, test_audit};
use sid_core::models::{OrgStatus, OrgType, Organization};
use sid_plugin::storage::StorageBackend;

/// An installation organization whose domain is not proved and whose kind is
/// not known here is stored and read back without either: no placeholder
/// stands in. Bugs prevented: the stores required a domain, so a hosted
/// organization without one could only be stored under a host it never
/// proved; and a kind, so a site of an existing organization was recorded as
/// a Community one.
pub async fn test_instance_organization_without_a_domain(backend: &dyn StorageBackend) {
    let mut org = Organization::implicit_community();
    org.org_type = None;
    org.status = OrgStatus::PendingDns;
    assert!(
        backend
            .insert_instance_organization(&org, test_audit())
            .await
            .unwrap()
    );
    let stored = backend.instance_organization().await.unwrap().unwrap();
    assert_eq!(stored.id, org.id);
    assert_eq!(stored.canonical_domain, None);
    assert_eq!(stored.org_type, None);
    assert_eq!(stored.status, OrgStatus::PendingDns);
}

/// Starters of one organization known beforehand agree as those of different
/// ones do: it is stored once, and every other insert of it, racing or later,
/// finds it stored. An identifier a reference holds stays refused. Bug
/// prevented: racing starters collided on the identifier instead of the
/// installation's one place, and all but the first failed.
pub async fn test_one_instance_organization_stored_by_racing_starters(
    backend: &dyn StorageBackend,
) {
    let referenced = Organization::implicit_community();
    let reference = sid_core::models::OrganizationReference {
        id: referenced.id,
        created_at: referenced.created_at,
    };
    assert!(
        backend
            .insert_organization_reference(&reference, test_audit())
            .await
            .unwrap()
    );
    assert!(
        backend
            .insert_instance_organization(&referenced, test_audit())
            .await
            .is_err(),
        "nothing was stored, so nothing is reported as stored"
    );

    // Each starter's connection is open already, so that the inserts meet.
    let reads = (0..8).map(|_| backend.instance_organization());
    for read in futures::future::join_all(reads).await {
        assert_eq!(read.unwrap(), None);
    }
    let org = Organization::implicit_community();
    let starters = (0..8).map(|_| backend.insert_instance_organization(&org, test_audit()));
    let stored: Vec<bool> = futures::future::join_all(starters)
        .await
        .into_iter()
        .map(|inserted| inserted.expect("a starter that lost the race finds it stored"))
        .collect();
    assert_eq!(stored.iter().filter(|stored| **stored).count(), 1);
    assert!(
        !backend
            .insert_instance_organization(&org, test_audit())
            .await
            .unwrap()
    );
    let kept = backend.instance_organization().await.unwrap().unwrap();
    assert_eq!(kept.id, org.id);
}

pub async fn test_instance_organization_and_clients(backend: &dyn StorageBackend) {
    assert!(backend.instance_organization().await.unwrap().is_none());

    // Starters racing: exactly one organization is stored and read back,
    // with the domain it proved.
    let proved = || Organization {
        canonical_domain: Some("sid.example.com".into()),
        ..Organization::implicit_community()
    };
    let (a, b) = (proved(), proved());
    let (ra, rb) = tokio::join!(
        backend.insert_instance_organization(&a, test_audit()),
        backend.insert_instance_organization(&b, test_audit()),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra ^ rb, "inserts: {ra} {rb}");
    let stored = backend.instance_organization().await.unwrap().unwrap();
    let winner = if ra { &a } else { &b };
    assert_eq!(stored.id, winner.id);
    assert_eq!(stored.canonical_domain, winner.canonical_domain);
    assert_eq!(stored.org_type, Some(OrgType::Community));
    assert_eq!(stored.status, OrgStatus::Active);
    assert!(
        !backend
            .insert_instance_organization(&Organization::implicit_community(), test_audit())
            .await
            .unwrap()
    );

    // Clients without an organization join it; a client in one keeps it.
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut unowned = create_test_oauth2_client(&format!("unowned-{}", uuid::Uuid::now_v7()));
    unowned.org_id = None;
    store_client(backend, &unowned, test_audit()).await.unwrap();
    let mut owned = create_test_oauth2_client(&format!("owned-{}", uuid::Uuid::now_v7()));
    owned.org_id = Some(stored.id);
    store_client(backend, &owned, test_audit()).await.unwrap();

    assert_eq!(
        backend
            .assign_unowned_clients(stored.id, test_audit())
            .await
            .unwrap(),
        1
    );
    let unowned_now = backend
        .get_oauth2_client(&unowned.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unowned_now.org_id, Some(stored.id));
    assert_eq!(
        unowned_now.revision,
        unowned.revision + 1,
        "the assignment is a write"
    );
    let owned_now = backend
        .get_oauth2_client(&owned.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owned_now.revision, owned.revision);

    // Idempotent: nothing is left to assign.
    assert_eq!(
        backend
            .assign_unowned_clients(stored.id, test_audit())
            .await
            .unwrap(),
        0
    );

    // Another organization this installation issues to is held as a
    // reference: its identity alone. Concurrent first holds agree, a repeat
    // writes nothing, and the installation's own organization is never one.
    assert!(backend.organization_references().await.unwrap().is_empty());
    let reference = sid_core::models::OrganizationReference {
        id: sid_core::models::OrgId::generate(),
        // Stores keep times to the microsecond.
        created_at: crate::conformance::trunc(jiff::Timestamp::now(), jiff::Unit::Microsecond),
    };
    let recipient = reference.id;
    let (ra, rb) = tokio::join!(
        backend.insert_organization_reference(&reference, test_audit()),
        backend.insert_organization_reference(&reference, test_audit()),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra ^ rb, "inserts: {ra} {rb}");
    assert!(
        !backend
            .insert_organization_reference(&reference, test_audit())
            .await
            .unwrap()
    );
    assert!(matches!(
        backend
            .insert_organization_reference(
                &sid_core::models::OrganizationReference::new(stored.id),
                test_audit()
            )
            .await,
        Err(sid_core::Error::Conflict(_))
    ));
    assert_eq!(
        backend.organization_references().await.unwrap(),
        vec![reference]
    );
    // An installation issues to as many organizations as register with it:
    // a further reference is held beside the first, listed by identifier.
    let further = sid_core::models::OrganizationReference {
        id: sid_core::models::OrgId::generate(),
        created_at: crate::conformance::trunc(jiff::Timestamp::now(), jiff::Unit::Microsecond),
    };
    assert!(
        backend
            .insert_organization_reference(&further, test_audit())
            .await
            .unwrap()
    );
    let mut both = vec![reference, further];
    both.sort_unstable_by_key(|held| held.id.into_uuid());
    assert_eq!(backend.organization_references().await.unwrap(), both);
    // The instance organization is unchanged by its references.
    assert_eq!(backend.instance_organization().await.unwrap(), Some(stored));
    // A client may belong to the referenced organization.
    let mut theirs = create_test_oauth2_client(&format!("recipient-{}", uuid::Uuid::now_v7()));
    theirs.org_id = Some(recipient);
    store_client(backend, &theirs, test_audit()).await.unwrap();
    assert_eq!(
        backend
            .get_oauth2_client(&theirs.client_id)
            .await
            .unwrap()
            .unwrap()
            .org_id,
        Some(recipient)
    );

    // Its clients' names are read by organization: only the organizations
    // asked for, each name with its organization, none for one without
    // clients. Bug prevented: naming the recipients by reading every client
    // of the installation.
    let mut second = create_test_oauth2_client(&format!("recipient-{}", uuid::Uuid::now_v7()));
    second.org_id = Some(recipient);
    second.client_name = "Another site".into();
    store_client(backend, &second, test_audit()).await.unwrap();
    let mut expected = vec![
        (recipient, theirs.client_name.clone()),
        (recipient, second.client_name.clone()),
    ];
    expected.sort();
    assert_eq!(
        backend
            .oauth2_client_names_of(&[recipient, further.id])
            .await
            .unwrap(),
        expected
    );
    assert!(
        backend
            .oauth2_client_names_of(&[further.id])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        backend
            .oauth2_client_names_of(&[])
            .await
            .unwrap()
            .is_empty()
    );

    // Asked in any order, an organization repeated, the answer is in one
    // order (organization, then name) and names each client once; two
    // clients of one organization with the same name stay two entries.
    let mut namesake = create_test_oauth2_client(&format!("recipient-{}", uuid::Uuid::now_v7()));
    namesake.org_id = Some(further.id);
    namesake.client_name = "Shared name".into();
    store_client(backend, &namesake, test_audit())
        .await
        .unwrap();
    let mut twin = create_test_oauth2_client(&format!("recipient-{}", uuid::Uuid::now_v7()));
    twin.org_id = Some(further.id);
    twin.client_name = "Shared name".into();
    store_client(backend, &twin, test_audit()).await.unwrap();
    let (low, high) = if recipient.into_uuid() < further.id.into_uuid() {
        (recipient, further.id)
    } else {
        (further.id, recipient)
    };
    let mut all = expected.clone();
    all.push((further.id, "Shared name".into()));
    all.push((further.id, "Shared name".into()));
    all.sort_by(|(a, x), (b, y)| a.into_uuid().cmp(&b.into_uuid()).then_with(|| x.cmp(y)));
    assert_eq!(
        backend
            .oauth2_client_names_of(&[high, low, high])
            .await
            .unwrap(),
        all
    );
}
