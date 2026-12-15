// SPDX-License-Identifier: AGPL-3.0-only
//! [`IssuerStore`] scenarios: one issuer per authority and recipient
//! organization, found by its handle, stored with its first signing key.

use crate::conformance::trunc;
use async_trait::async_trait;
use jiff::{Timestamp, Unit};
use sid_core::models::{
    AuditEntry, IssuerAuthority, IssuerHandle, IssuerId, IssuerPublicKey, IssuerSigningKey,
    MutationContext, OidcIssuer, OrgId, SigningAlgorithm,
};

const EDDSA: SigningAlgorithm = SigningAlgorithm::EdDSA;

use crate::IssuerStore;

/// What a backend's harness supplies to the scenarios.
#[async_trait]
pub trait IssuerHarness: Send + Sync {
    fn store(&self) -> &dyn IssuerStore;

    /// An organization the store accepts as a recipient, without an issuer
    /// yet. A store that keeps a single installation organization gives it,
    /// so its harness runs each scenario on a fresh store.
    async fn organization(&self) -> OrgId;

    /// A further recipient organization, without an issuer yet and apart
    /// from every one given before: a recipient registered beside the
    /// installation's own. A store whose `organization` is new at every
    /// call needs nothing else.
    async fn other_organization(&self) -> OrgId {
        self.organization().await
    }
}

fn ctx() -> MutationContext {
    AuditEntry::system("conformance", "issuer_store").into()
}

/// A new local issuer of `org` with its generation-1 key, its times at the
/// millisecond precision every store keeps.
fn issuer(org: OrgId) -> (OidcIssuer, IssuerSigningKey) {
    let now = trunc(Timestamp::now(), Unit::Millisecond);
    let id = IssuerId::generate();
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id,
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org,
        created_at: now,
    };
    let key = IssuerSigningKey {
        issuer_id: id,
        generation: 1,
        key_id: format!("kid-{id}"),
        public_key: IssuerPublicKey::Ed25519([9; 32]),
        sealed_private_key: vec![1, 2, 3, 4],
        created_at: now,
        published_at: Some(now),
        activated_at: Some(now),
    };
    (issuer, key)
}

/// A Standby key of `issuer` as generation `generation`, created now, its
/// publication not recorded.
fn standby_key(issuer: &OidcIssuer, generation: u32, tag: u8) -> IssuerSigningKey {
    IssuerSigningKey {
        issuer_id: issuer.id,
        generation,
        key_id: format!("kid-{generation}-{tag}-{}", issuer.id),
        public_key: IssuerPublicKey::Ed25519([tag; 32]),
        sealed_private_key: vec![tag],
        created_at: trunc(Timestamp::now(), Unit::Millisecond),
        published_at: None,
        activated_at: None,
    }
}

fn ms(at: Timestamp) -> Timestamp {
    trunc(at, Unit::Millisecond)
}

/// Creators racing for an issuer's next generation store one Standby key;
/// the other is a conflict. A further Standby key may wait beside it. The
/// keys are listed without signing: the first generation stays Active. A
/// key that is activated or carries a publication, or of an unknown issuer,
/// is refused without effect.
/// Bug prevented: two keys under one generation.
pub async fn a_standby_key_is_created_once<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let (stored, first) = issuer(h.organization().await);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&first), ctx())
            .await
            .unwrap()
    );

    let (a, b) = (standby_key(&stored, 2, 2), standby_key(&stored, 2, 3));
    let (ra, rb) = tokio::join!(
        store.add_oidc_issuer_signing_key(&a, ctx()),
        store.add_oidc_issuer_signing_key(&b, ctx()),
    );
    assert!(ra.is_ok() ^ rb.is_ok(), "creations: {ra:?} {rb:?}");
    let (winner, lost) = if ra.is_ok() { (a, rb) } else { (b, ra) };
    assert!(
        matches!(lost, Err(sid_core::Error::Conflict(_))),
        "{lost:?}"
    );

    let mut activated = standby_key(&stored, 3, 5);
    activated.activated_at = Some(activated.created_at);
    assert!(
        store
            .add_oidc_issuer_signing_key(&activated, ctx())
            .await
            .is_err()
    );
    let mut published = standby_key(&stored, 3, 7);
    published.published_at = Some(published.created_at);
    assert!(
        store
            .add_oidc_issuer_signing_key(&published, ctx())
            .await
            .is_err()
    );
    let orphan = IssuerSigningKey {
        issuer_id: IssuerId::generate(),
        ..standby_key(&stored, 2, 6)
    };
    assert!(
        store
            .add_oidc_issuer_signing_key(&orphan, ctx())
            .await
            .is_err()
    );
    let beside = standby_key(&stored, 3, 4);
    store
        .add_oidc_issuer_signing_key(&beside, ctx())
        .await
        .unwrap();

    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(keys, [first, winner, beside]);
    assert_eq!(
        IssuerSigningKey::active(&keys, EDDSA).unwrap().generation,
        1
    );
}

/// A key's publication is recorded once: a later or concurrent record
/// answers the first time and moves nothing, so the window a key waits
/// cannot be extended by observing it again. An unknown key records nothing.
/// Bug prevented: a repeated early activation pushing the key's window
/// forward without end.
pub async fn a_key_publication_is_recorded_once<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let (stored, first) = issuer(h.organization().await);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&first), ctx())
            .await
            .unwrap()
    );
    let next = standby_key(&stored, 2, 2);
    store
        .add_oidc_issuer_signing_key(&next, ctx())
        .await
        .unwrap();
    let (a, b) = (
        ms(Timestamp::now()),
        ms(Timestamp::now()) + jiff::SignedDuration::from_secs(1),
    );
    let (ra, rb) = tokio::join!(
        store.record_oidc_issuer_signing_key_published(stored.id, &next.key_id, a, ctx()),
        store.record_oidc_issuer_signing_key_published(stored.id, &next.key_id, b, ctx()),
    );
    let (ra, rb) = (ra.unwrap().unwrap(), rb.unwrap().unwrap());
    assert_eq!(ra, rb, "the two records disagree");
    assert!(ra == a || ra == b);
    let later = b + jiff::SignedDuration::from_secs(60);
    assert_eq!(
        store
            .record_oidc_issuer_signing_key_published(stored.id, &next.key_id, later, ctx())
            .await
            .unwrap(),
        Some(ra)
    );
    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(keys[1].published_at, Some(ra));
    assert_eq!(
        store
            .record_oidc_issuer_signing_key_published(stored.id, "no-such-kid", a, ctx())
            .await
            .unwrap(),
        None
    );
}

/// A Standby key is activated only once its recorded publication is no
/// later than the window's start, never before it is recorded at all; then
/// it is Active and the former Active key Retiring, both still listed.
/// Activating it again, or the Retiring key, or an unknown key ID, is
/// refused without effect, and so is the losing one of two concurrent
/// activations: one Active key results.
/// Bug prevented: a key signing before relying parties could cache it, or
/// two keys both believed Active by different replicas.
pub async fn a_standby_key_is_activated_once<H: IssuerHarness>(h: &H) {
    use sid_core::models::{KeyActivationRefusal, KeyState};
    let store = h.store();
    let (stored, first) = issuer(h.organization().await);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&first), ctx())
            .await
            .unwrap()
    );
    let next = standby_key(&stored, 2, 2);
    store
        .add_oidc_issuer_signing_key(&next, ctx())
        .await
        .unwrap();
    let far = ms(Timestamp::now()) + jiff::SignedDuration::from_hours(10);
    assert_eq!(
        store
            .activate_oidc_issuer_signing_key(stored.id, &next.key_id, far, far, ctx())
            .await
            .unwrap(),
        Err(KeyActivationRefusal::Unpublished),
        "a key whose publication is not recorded was activated"
    );
    let published = store
        .record_oidc_issuer_signing_key_published(
            stored.id,
            &next.key_id,
            ms(Timestamp::now()),
            ctx(),
        )
        .await
        .unwrap()
        .unwrap();

    let early = published - jiff::SignedDuration::from_millis(1);
    let refused = store
        .activate_oidc_issuer_signing_key(stored.id, &next.key_id, early, Timestamp::now(), ctx())
        .await
        .unwrap();
    assert_eq!(
        refused,
        Err(KeyActivationRefusal::TooEarly {
            published_at: published
        })
    );
    assert_eq!(
        IssuerSigningKey::active(
            &store.oidc_issuer_signing_keys(stored.id).await.unwrap(),
            EDDSA
        )
        .unwrap()
        .generation,
        1,
        "a refused activation changed the signing key"
    );

    let now = ms(Timestamp::now());
    let (ra, rb) = tokio::join!(
        store.activate_oidc_issuer_signing_key(stored.id, &next.key_id, published, now, ctx()),
        store.activate_oidc_issuer_signing_key(stored.id, &next.key_id, published, now, ctx()),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra.is_ok() ^ rb.is_ok(), "activations: {ra:?} {rb:?}");
    let activated = ra.clone().or(rb.clone()).unwrap();
    assert_eq!(activated.generation, 2);
    assert!(activated.activated_at.unwrap() >= now);
    assert_eq!(
        ra.err().or(rb.err()),
        Some(KeyActivationRefusal::NotStandby)
    );

    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].state(&keys), KeyState::Retiring);
    assert_eq!(keys[1].generation, 2);
    assert_eq!(keys[1].activated_at.map(ms), activated.activated_at.map(ms));
    assert_eq!(keys[1].state(&keys), KeyState::Active);
    let at = now;

    for kid in [&first.key_id, &next.key_id] {
        assert_eq!(
            store
                .activate_oidc_issuer_signing_key(stored.id, kid, at, at, ctx())
                .await
                .unwrap(),
            Err(KeyActivationRefusal::NotStandby)
        );
    }
    assert_eq!(
        store
            .activate_oidc_issuer_signing_key(stored.id, "no-such-kid", at, at, ctx())
            .await
            .unwrap(),
        Err(KeyActivationRefusal::Unknown)
    );
    assert_eq!(
        store
            .activate_oidc_issuer_signing_key(IssuerId::generate(), &next.key_id, at, at, ctx())
            .await
            .unwrap(),
        Err(KeyActivationRefusal::Unknown)
    );
    assert_eq!(
        store.oidc_issuer_signing_keys(stored.id).await.unwrap(),
        keys
    );
}

/// Two prepared keys wait together; activating the newer one leaves the
/// older one Standby, and activating that one afterwards makes it the one
/// signing key, even with a clock reading earlier than the first activation:
/// the order is the activations', not the clock's or the generations'.
/// Bug prevented: a prepared key that could never be chosen once a newer one
/// was activated, or a later activation losing to an earlier one.
pub async fn two_prepared_keys_are_chosen_by_kid<H: IssuerHarness>(h: &H) {
    use sid_core::models::KeyState;
    let store = h.store();
    let (stored, first) = issuer(h.organization().await);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&first), ctx())
            .await
            .unwrap()
    );
    let (second, third) = (standby_key(&stored, 2, 2), standby_key(&stored, 3, 3));
    for key in [&second, &third] {
        store.add_oidc_issuer_signing_key(key, ctx()).await.unwrap();
        store
            .record_oidc_issuer_signing_key_published(
                stored.id,
                &key.key_id,
                ms(Timestamp::now()),
                ctx(),
            )
            .await
            .unwrap();
    }
    let ready = ms(Timestamp::now()) + jiff::SignedDuration::from_secs(1);
    let later = ready + jiff::SignedDuration::from_hours(1);
    store
        .activate_oidc_issuer_signing_key(stored.id, &third.key_id, ready, later, ctx())
        .await
        .unwrap()
        .unwrap();
    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(
        IssuerSigningKey::active(&keys, EDDSA).unwrap().key_id,
        third.key_id
    );
    assert_eq!(keys[1].state(&keys), KeyState::Standby);
    assert_eq!(keys[0].state(&keys), KeyState::Retiring);

    // An hour "earlier" by this caller's clock, still after in effect.
    store
        .activate_oidc_issuer_signing_key(stored.id, &second.key_id, ready, ready, ctx())
        .await
        .unwrap()
        .unwrap();
    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(
        IssuerSigningKey::active(&keys, EDDSA).unwrap().key_id,
        second.key_id
    );
    assert_eq!(
        keys.iter()
            .filter(|k| k.state(&keys) == KeyState::Active)
            .count(),
        1
    );
    assert_eq!(keys[2].state(&keys), KeyState::Retiring);
}

/// Provisioners racing for one context store exactly one issuer, found by its
/// authority and organization and by its handle, with its first key; the
/// loser's handle names nothing, and a later provisioning writes nothing.
pub async fn issuer_provisioned_once<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let org = h.organization().await;
    assert!(
        store
            .oidc_issuer_for(IssuerAuthority::Local, org)
            .await
            .unwrap()
            .is_none()
    );

    let ((a, a_key), (b, b_key)) = (issuer(org), issuer(org));
    let (ra, rb) = tokio::join!(
        store.insert_oidc_issuer(&a, std::slice::from_ref(&a_key), ctx()),
        store.insert_oidc_issuer(&b, std::slice::from_ref(&b_key), ctx()),
    );
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra ^ rb, "inserts: {ra} {rb}");
    let (winner, winner_key, loser) = if ra {
        (&a, &a_key, &b)
    } else {
        (&b, &b_key, &a)
    };

    let stored = store
        .oidc_issuer_for(IssuerAuthority::Local, org)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&stored, winner);
    assert_eq!(
        store
            .oidc_issuer_by_handle(&winner.handle)
            .await
            .unwrap()
            .as_ref(),
        Some(winner)
    );
    assert!(
        store
            .oidc_issuer_by_handle(&loser.handle)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .oidc_issuer_signing_keys(loser.id)
            .await
            .unwrap()
            .is_empty()
    );

    let keys = store.oidc_issuer_signing_keys(winner.id).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].generation, 1);
    assert_eq!(keys[0].key_id, winner_key.key_id);
    assert_eq!(keys[0].public_key, winner_key.public_key);
    assert_eq!(keys[0].sealed_private_key, winner_key.sealed_private_key);
    assert_eq!(keys[0].created_at, winner_key.created_at);

    let (again, again_key) = issuer(org);
    assert!(
        !store
            .insert_oidc_issuer(&again, std::slice::from_ref(&again_key), ctx())
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .oidc_issuer_for(IssuerAuthority::Local, org)
            .await
            .unwrap()
            .unwrap()
            .id,
        winner.id
    );
}

/// A first key that belongs to another issuer, or is not generation 1, is
/// refused and nothing is stored.
pub async fn foreign_first_key_refused<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let org = h.organization().await;
    let (issuer_a, _) = issuer(org);
    let (_, foreign_key) = issuer(org);
    assert!(
        store
            .insert_oidc_issuer(&issuer_a, std::slice::from_ref(&foreign_key), ctx())
            .await
            .is_err()
    );
    let (issuer_b, mut second_generation) = issuer(org);
    second_generation.generation = 2;
    assert!(
        store
            .insert_oidc_issuer(&issuer_b, std::slice::from_ref(&second_generation), ctx())
            .await
            .is_err()
    );
    assert!(
        store
            .oidc_issuer_for(IssuerAuthority::Local, org)
            .await
            .unwrap()
            .is_none()
    );
}

/// A handle no issuer holds names nothing, and an issuer without keys has
/// none: the store never falls back to another issuer or a default.
pub async fn unknown_handle_names_nothing<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let (stored, key) = issuer(h.organization().await);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&key), ctx())
            .await
            .unwrap()
    );
    assert!(
        store
            .oidc_issuer_by_handle(&IssuerHandle::generate())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .oidc_issuer_signing_keys(IssuerId::generate())
            .await
            .unwrap()
            .is_empty()
    );
}

/// A restored issuer keeps its identity and every key generation as sealed
/// at the source; restoring exactly the same again writes nothing, and the
/// store lists it.
pub async fn issuer_restored_as_stored<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let org = h.organization().await;
    let (restored, first) = issuer(org);
    let mut second = first.clone();
    second.generation = 2;
    second.key_id = format!("kid-2-{}", restored.id);
    second.sealed_private_key = vec![5, 6, 7];
    let keys = [first, second];

    assert!(
        store
            .import_oidc_issuer(&restored, &keys, ctx())
            .await
            .unwrap()
    );
    assert!(
        !store
            .import_oidc_issuer(&restored, &keys, ctx())
            .await
            .unwrap(),
        "an exact repeat writes nothing"
    );

    assert_eq!(
        store
            .oidc_issuer_by_handle(&restored.handle)
            .await
            .unwrap()
            .as_ref(),
        Some(&restored)
    );
    assert_eq!(
        store.oidc_issuer_signing_keys(restored.id).await.unwrap(),
        keys
    );
    assert!(store.list_oidc_issuers().await.unwrap().contains(&restored));
}

/// A restore never replaces what is stored: an issuer of the same id that
/// differs in a key, or in its URL, is a conflict and changes nothing; a key
/// history that skips a generation or names another issuer is refused.
pub async fn issuer_restore_never_replaces<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let org = h.organization().await;
    let (restored, key) = issuer(org);
    assert!(
        store
            .import_oidc_issuer(&restored, std::slice::from_ref(&key), ctx())
            .await
            .unwrap()
    );

    let mut other_key = key.clone();
    other_key.sealed_private_key = vec![9, 9];
    let changed_key = store
        .import_oidc_issuer(&restored, &[other_key], ctx())
        .await
        .expect_err("a different key under a stored issuer");
    assert!(
        matches!(changed_key, sid_core::Error::Conflict(_)),
        "{changed_key:?}"
    );
    let mut moved = restored.clone();
    moved.canonical_url = "https://other.example.com/i/x".into();
    let changed_url = store
        .import_oidc_issuer(&moved, std::slice::from_ref(&key), ctx())
        .await
        .expect_err("a different URL under a stored issuer");
    assert!(
        matches!(changed_url, sid_core::Error::Conflict(_)),
        "{changed_url:?}"
    );
    assert_eq!(
        store.oidc_issuer_signing_keys(restored.id).await.unwrap(),
        [key]
    );

    let (gap, gap_key) = issuer(h.organization().await);
    let mut third = gap_key.clone();
    third.generation = 3;
    assert!(
        store
            .import_oidc_issuer(&gap, &[gap_key, third], ctx())
            .await
            .is_err()
    );
    let (foreign, _) = issuer(h.organization().await);
    let (_, foreign_key) = issuer(org);
    assert!(
        store
            .import_oidc_issuer(&foreign, &[foreign_key], ctx())
            .await
            .is_err()
    );
    assert!(
        store
            .oidc_issuer_by_handle(&gap.handle)
            .await
            .unwrap()
            .is_none()
    );
}

/// A stored handle and a stored canonical URL stay their issuer's: no issuer
/// is ever deleted, so neither is free again. Another issuer carrying one of
/// them is stored neither by provisioning nor by a restore, and the stored
/// issuer keeps its handle, URL and keys. Each newcomer is for a recipient of
/// its own that has no issuer, so the handle or the URL is all it shares with
/// the stored issuer: the refusal is not the recipient's, which takes an
/// issuer of its own right after.
pub async fn a_handle_and_url_stay_their_issuers<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let org = h.organization().await;
    let (stored, key) = issuer(org);
    assert!(
        store
            .insert_oidc_issuer(&stored, std::slice::from_ref(&key), ctx())
            .await
            .unwrap()
    );

    let handle_org = h.other_organization().await;
    let url_org = h.other_organization().await;
    assert!(org != handle_org && org != url_org && handle_org != url_org);
    let (mut same_handle, handle_key) = issuer(handle_org);
    same_handle.handle = stored.handle.clone();
    let (mut same_url, url_key) = issuer(url_org);
    same_url.canonical_url = stored.canonical_url.clone();

    for (newcomer, newcomer_key) in [(&same_handle, &handle_key), (&same_url, &url_key)] {
        // Not `Ok(false)` either: that answer is for a context that already
        // has an issuer, and this recipient has none.
        let provisioned = store
            .insert_oidc_issuer(newcomer, std::slice::from_ref(newcomer_key), ctx())
            .await;
        assert!(
            provisioned.is_err(),
            "provisioned beside the stored issuer: {provisioned:?}"
        );
        let restored = store
            .import_oidc_issuer(newcomer, std::slice::from_ref(newcomer_key), ctx())
            .await;
        assert!(
            matches!(restored, Err(sid_core::Error::Conflict(_))),
            "restored beside the stored issuer: {restored:?}"
        );
        assert!(
            store
                .oidc_issuer_signing_keys(newcomer.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .oidc_issuer_for(IssuerAuthority::Local, newcomer.recipient_org)
                .await
                .unwrap()
                .is_none(),
            "the refused newcomer left its recipient an issuer"
        );
        // The recipient itself is one the store serves: an issuer that
        // shares nothing with the stored one is provisioned for it.
        let (own, own_key) = issuer(newcomer.recipient_org);
        assert!(
            store
                .insert_oidc_issuer(&own, std::slice::from_ref(&own_key), ctx())
                .await
                .unwrap()
        );
    }

    assert_eq!(
        store
            .oidc_issuer_by_handle(&stored.handle)
            .await
            .unwrap()
            .as_ref(),
        Some(&stored)
    );
    assert!(
        store
            .oidc_issuer_by_handle(&same_url.handle)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.oidc_issuer_signing_keys(stored.id).await.unwrap(),
        [key]
    );
    let listed = store.list_oidc_issuers().await.unwrap();
    assert!(listed.contains(&stored));
    assert!(
        listed
            .iter()
            .all(|issuer| issuer.id != same_handle.id && issuer.id != same_url.id)
    );
}

/// An issuer serves an organization the store knows.
pub async fn unknown_organization_refused<H: IssuerHarness>(h: &H) {
    let store = h.store();
    let (unknown, key) = issuer(OrgId::generate());
    assert!(
        store
            .insert_oidc_issuer(&unknown, std::slice::from_ref(&key), ctx())
            .await
            .is_err()
    );
    assert!(
        store
            .oidc_issuer_by_handle(&unknown.handle)
            .await
            .unwrap()
            .is_none()
    );
}

/// A generation-`generation` RSA key of `issuer`, active or Standby.
fn rsa_key(issuer: &OidcIssuer, generation: u32, tag: u8, active: bool) -> IssuerSigningKey {
    let created_at = trunc(Timestamp::now(), Unit::Millisecond);
    IssuerSigningKey {
        issuer_id: issuer.id,
        generation,
        key_id: format!("kid-rsa-{generation}-{tag}-{}", issuer.id),
        public_key: IssuerPublicKey::Rsa {
            modulus: vec![tag; 256],
            exponent: vec![1, 0, 1],
        },
        sealed_private_key: vec![tag, tag],
        created_at,
        published_at: active.then_some(created_at),
        activated_at: active.then_some(created_at),
    }
}

/// An issuer is stored with an active key of each algorithm, every key read
/// back as written (an RSA key with its exponent). Activating a new RSA
/// generation retires only the former RSA key: the EdDSA key keeps signing.
/// A first key of an algorithm that is not active is refused.
/// Bug prevented: RSA keys stored without their exponent, or one algorithm's
/// rotation retiring the other algorithm's signing key.
pub async fn each_algorithm_keeps_its_own_active_key<H: IssuerHarness>(h: &H) {
    use sid_core::models::KeyState;
    let store = h.store();
    let (stored, first) = issuer(h.organization().await);
    let rsa = rsa_key(&stored, 2, 3, true);
    assert!(
        store
            .insert_oidc_issuer(&stored, &[first.clone(), rsa.clone()], ctx())
            .await
            .unwrap()
    );
    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(keys, [first.clone(), rsa.clone()]);
    assert_eq!(IssuerSigningKey::active(&keys, EDDSA), Some(&first));
    assert_eq!(
        IssuerSigningKey::active(&keys, SigningAlgorithm::Rs256),
        Some(&rsa)
    );

    let next = rsa_key(&stored, 3, 4, false);
    store
        .add_oidc_issuer_signing_key(&next, ctx())
        .await
        .unwrap();
    let published = store
        .record_oidc_issuer_signing_key_published(
            stored.id,
            &next.key_id,
            ms(Timestamp::now()),
            ctx(),
        )
        .await
        .unwrap()
        .unwrap();
    store
        .activate_oidc_issuer_signing_key(
            stored.id,
            &next.key_id,
            published,
            ms(Timestamp::now()),
            ctx(),
        )
        .await
        .unwrap()
        .unwrap();
    let keys = store.oidc_issuer_signing_keys(stored.id).await.unwrap();
    assert_eq!(keys[0].state(&keys), KeyState::Active);
    assert_eq!(keys[1].state(&keys), KeyState::Retiring);
    assert_eq!(keys[2].state(&keys), KeyState::Active);
    assert_eq!(keys[2].public_key, next.public_key);

    let (refused, refused_first) = issuer(h.other_organization().await);
    let standby_rsa = rsa_key(&refused, 2, 5, false);
    assert!(
        store
            .insert_oidc_issuer(&refused, &[refused_first, standby_rsa], ctx())
            .await
            .is_err()
    );
    assert!(
        store
            .oidc_issuer_by_handle(&refused.handle)
            .await
            .unwrap()
            .is_none()
    );
}
