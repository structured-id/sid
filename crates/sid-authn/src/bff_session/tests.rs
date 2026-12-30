// SPDX-License-Identifier: AGPL-3.0-only
use std::sync::Arc;

use async_trait::async_trait;
use sid_plugin::{InProcessCeremonyState, SingleUseAdmissions};

use super::*;

const LONG: Duration = Duration::from_secs(3600);

/// The shipped lifetime of a pending authorization. None of these tests is
/// about that number, so they all take the configured default and say so once
/// here rather than at every construction.
const PENDING_TTL: Duration = Duration::from_secs(300);

/// The connection binding records are made under; the store keeps it, the
/// BFF compares it.
const CONN: &str = "https://sid.example.com/i/0123456789abcdef0123456789abcdef\naccount-web\nhttps://sid.example.com/account";

/// A store with the two session lifetimes a test cares about.
fn build(
    backend: Arc<dyn CeremonyStateStore>,
    max_age: Duration,
    idle_timeout: Duration,
) -> BffSessionStore {
    BffSessionStore::new(backend, max_age, idle_timeout, PENDING_TTL)
}

fn memory() -> Arc<InProcessCeremonyState> {
    Arc::new(InProcessCeremonyState::new())
}

fn store() -> BffSessionStore {
    build(memory(), LONG, LONG)
}

/// Two stores over one authoritative store: what a load balancer does to a
/// BFF.
fn replica_pair() -> (BffSessionStore, BffSessionStore) {
    let backend: Arc<dyn CeremonyStateStore> = memory();
    (
        build(backend.clone(), LONG, LONG),
        build(backend, LONG, LONG),
    )
}

fn test_claims() -> SessionClaims {
    SessionClaims {
        sub: "up_01HY000000000000000000".into(),
        iss: "https://sid.example.com".into(),
        exp: 0,
        iat: 0,
        auth_time: 0,
        acr: "standard".into(),
        scope: "openid".into(),
        roles: String::new(),
        sid: "sess_01HY000000000000000000".into(),
        jti: "tok_01HY000000000000000000".into(),
        email: Some("user@sid.example.com".into()),
        name: None,
        preferred_username: None,
        groups: None,
    }
}

/// The key the store holds the session of the issued `id` under.
fn stored_under(id: &str) -> CeremonyKey<'static> {
    session_key(&issued(id).expect("an issued id")).into_owned()
}

/// What another replica does to a session between this one's read and its
/// write.
enum Meanwhile {
    /// Signs the session out.
    Destroy,
    /// Stores its own version of the session (a refresh it completed).
    Write(Vec<u8>),
}

/// A store a test watches and steers: it counts writes, so a test can say
/// how many round trips a read costs; it lets another replica act right
/// after the next read of a session, a deterministic stand-in for the
/// interleaving of two replicas; or it fails every call, to prove the store
/// reports a failure instead of reporting an empty store.
struct Probe {
    inner: InProcessCeremonyState,
    writes: std::sync::atomic::AtomicUsize,
    after_read: std::sync::Mutex<Option<(CeremonyKey<'static>, Meanwhile)>>,
    broken: bool,
}

impl Probe {
    fn new() -> Self {
        Self {
            inner: InProcessCeremonyState::new(),
            writes: std::sync::atomic::AtomicUsize::new(0),
            after_read: std::sync::Mutex::new(None),
            broken: false,
        }
    }

    fn broken() -> Self {
        Self {
            broken: true,
            ..Self::new()
        }
    }

    fn writes(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// After the next read of session `id`, `meanwhile` happens.
    fn after_next_read(&self, id: &str, meanwhile: Meanwhile) {
        *self.after_read.lock().unwrap() = Some((stored_under(id), meanwhile));
    }

    /// The stored form of session `id`, read past the probe.
    async fn stored(&self, id: &str) -> Option<Vec<u8>> {
        self.inner
            .read_ceremony_state(SESSIONS, &stored_under(id))
            .await
            .unwrap()
    }

    fn check(&self) -> sid_core::Result<()> {
        if self.broken {
            return Err(sid_core::Error::Storage("down".into()));
        }
        Ok(())
    }

    fn count_write(&self) {
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[async_trait]
impl SingleUseAdmissions for Probe {
    async fn admit_once(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        ttl: Duration,
    ) -> sid_core::Result<bool> {
        self.check()?;
        self.inner.admit_once(namespace, key, ttl).await
    }

    async fn admit_for(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        holder: &[u8],
        ttl: Duration,
    ) -> sid_core::Result<bool> {
        self.check()?;
        self.inner.admit_for(namespace, key, holder, ttl).await
    }
}

#[async_trait]
impl CeremonyStateStore for Probe {
    async fn put_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: Duration,
    ) -> sid_core::Result<()> {
        self.check()?;
        self.count_write();
        self.inner
            .put_ceremony_state(namespace, key, value, ttl)
            .await
    }

    async fn take_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        self.check()?;
        self.inner.take_ceremony_state(namespace, key).await
    }

    async fn read_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        self.check()?;
        let read = self.inner.read_ceremony_state(namespace, key).await?;
        let due = {
            let mut armed = self.after_read.lock().unwrap();
            match armed.take() {
                Some((id, meanwhile)) if namespace == SESSIONS && id == *key => Some(meanwhile),
                other => {
                    *armed = other;
                    None
                }
            }
        };
        match due {
            Some(Meanwhile::Destroy) => {
                self.inner.take_ceremony_state(namespace, key).await?;
            }
            Some(Meanwhile::Write(value)) => {
                self.inner
                    .put_ceremony_state(namespace, key, &value, LONG)
                    .await?;
            }
            None => {}
        }
        Ok(read)
    }

    async fn replace_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: Duration,
    ) -> sid_core::Result<bool> {
        self.check()?;
        self.count_write();
        self.inner
            .replace_ceremony_state(namespace, key, expected, value, ttl)
            .await
    }

    async fn count_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        window: Duration,
    ) -> sid_core::Result<sid_plugin::CountedEvent> {
        self.check()?;
        self.inner.count_event(namespace, key, window).await
    }

    async fn uncount_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        event: &sid_plugin::CountedEvent,
    ) -> sid_core::Result<()> {
        self.check()?;
        self.inner.uncount_event(namespace, key, event).await
    }

    async fn read_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<u64> {
        self.check()?;
        self.inner.read_count(namespace, key).await
    }

    async fn clear_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<()> {
        self.check()?;
        self.inner.clear_count(namespace, key).await
    }

    async fn purge_expired_ceremony_state(&self) -> sid_core::Result<u64> {
        self.check()?;
        self.inner.purge_expired_ceremony_state().await
    }
}

/// A session whose idle window is due to be pushed out on its next read,
/// stored in `probe`: its id and stored form.
async fn idle_session(s: &BffSessionStore, probe: &Probe) -> (String, BffSession) {
    let (id, _) = s
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    let raw = probe.stored(&id).await.unwrap();
    let mut session: BffSession = serde_json::from_slice(&raw).unwrap();
    session.last_access = Timestamp::now() - jiff::SignedDuration::from_hours(2);
    probe
        .inner
        .put_ceremony_state(
            SESSIONS,
            &stored_under(&id),
            &serde_json::to_vec(&session).unwrap(),
            LONG,
        )
        .await
        .unwrap();
    (id, session)
}

/// A sign-out on another replica between this replica's read and its push of
/// the idle window must stay a sign-out: the push must not write the session
/// back.
#[tokio::test]
async fn test_idle_push_does_not_resurrect_a_destroyed_session() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, LONG);
    let (id, _) = idle_session(&s, &probe).await;

    probe.after_next_read(&id, Meanwhile::Destroy);
    assert!(s.get_session(&id).await.unwrap().is_none());
    assert!(probe.stored(&id).await.is_none());
}

/// A refresh another replica stored between this replica's read and its push
/// of the idle window must survive: the push must not restore the refresh
/// token the issuer already rotated.
#[tokio::test]
async fn test_idle_push_does_not_undo_a_refresh() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, LONG);
    let (id, mut refreshed) = idle_session(&s, &probe).await;
    refreshed.access_token = "access-2".into();
    refreshed.refresh_token = Some("refresh-2".into());

    probe.after_next_read(
        &id,
        Meanwhile::Write(serde_json::to_vec(&refreshed).unwrap()),
    );
    s.get_session(&id).await.unwrap();

    let stored: BffSession = serde_json::from_slice(&probe.stored(&id).await.unwrap()).unwrap();
    assert_eq!(
        stored
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("refresh-2")
    );
    assert_eq!(stored.bearer(), "access-2");
}

/// Tokens of a refresh that completes after the session was signed out are
/// not stored: the session stays gone.
#[tokio::test]
async fn test_replace_tokens_does_not_resurrect_a_destroyed_session() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, LONG);
    let (id, _) = s
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();

    probe.after_next_read(&id, Meanwhile::Destroy);
    let outcome = s
        .replace_tokens(
            &id,
            &"refresh".into(),
            "access-2".into(),
            Some("refresh-2".into()),
            test_claims(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, TokenReplacement::Ended), "{outcome:?}");
    assert!(probe.stored(&id).await.is_none());
}

/// Tokens of a refresh are stored even when another write (an idle push)
/// landed between the read and the write: the refresh is applied to the
/// current session, not lost.
#[tokio::test]
async fn test_replace_tokens_applies_over_a_concurrent_write() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, LONG);
    let (id, mut touched) = idle_session(&s, &probe).await;
    touched.last_access = Timestamp::now();

    probe.after_next_read(&id, Meanwhile::Write(serde_json::to_vec(&touched).unwrap()));
    let outcome = s
        .replace_tokens(
            &id,
            &"refresh".into(),
            "access-2".into(),
            Some("refresh-2".into()),
            test_claims(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, TokenReplacement::Replaced), "{outcome:?}");
    let stored = s.get_session(&id).await.unwrap().unwrap();
    assert_eq!(stored.bearer(), "access-2");
}

/// A refresh result for a refresh token the session no longer holds (another
/// replica refreshed after this one's claim expired) is not stored over the
/// newer tokens; the caller gets the session as it is.
#[tokio::test]
async fn test_replace_tokens_refuses_a_superseded_refresh() {
    let s = store();
    let (id, _) = s
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    let outcome = s
        .replace_tokens(
            &id,
            &"refresh-0".into(),
            "access-stale".into(),
            Some("refresh-stale".into()),
            test_claims(),
        )
        .await
        .unwrap();
    let TokenReplacement::Superseded(current) = outcome else {
        panic!("a superseded refresh is refused, got {outcome:?}");
    };
    assert_eq!(current.bearer(), "access-1");
    let stored = s.get_session(&id).await.unwrap().unwrap();
    assert_eq!(stored.bearer(), "access-1");
    assert_eq!(
        stored
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("refresh-1")
    );
}

/// A refresh of the token the session holds replaces it.
#[tokio::test]
async fn test_replace_tokens_applies_a_current_refresh() {
    let s = store();
    let (id, _) = s
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    let outcome = s
        .replace_tokens(
            &id,
            &"refresh-1".into(),
            "access-2".into(),
            Some("refresh-2".into()),
            test_claims(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, TokenReplacement::Replaced), "{outcome:?}");
    assert_eq!(
        s.get_session(&id).await.unwrap().unwrap().bearer(),
        "access-2"
    );
}

/// Every version these tests hold needs its refresh.
fn always(_: &BffSession) -> bool {
    true
}

/// Whether `s` wins the refresh of session `id`, read holding `from`.
async fn wins(s: &BffSessionStore, id: &str, from: &str) -> bool {
    match s
        .claim_refresh(id, &from.into(), LONG, always)
        .await
        .unwrap()
    {
        RefreshClaim::Claimed(..) => true,
        RefreshClaim::HeldElsewhere => false,
        other => panic!("not a claim outcome: {other:?}"),
    }
}

/// One refresh per session at a time, across replicas: the first claim wins
/// and the others are refused until it expires.
#[tokio::test]
async fn test_claim_refresh_has_one_holder() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    assert!(wins(&a, &id, "refresh").await);
    assert!(!wins(&b, &id, "refresh").await);
    assert!(!wins(&a, &id, "refresh").await);
}

/// A failed refresh ends its own claim and no other: when its call reaches
/// the store only after the claim lapsed and another replica claimed the same
/// version, that claim stands and nobody presents the token beside it.
#[tokio::test]
async fn a_failed_refresh_ends_only_its_own_claim() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    let claim = async |s: &BffSessionStore, hold| match s
        .claim_refresh(&id, &"refresh".into(), hold, always)
        .await
        .unwrap()
    {
        RefreshClaim::Claimed(_, held) => held,
        other => panic!("not claimed: {other:?}"),
    };
    let lapsed = claim(&a, Duration::ZERO).await;
    let live = claim(&b, LONG).await;

    a.end_failed_refresh(&lapsed).await.unwrap();
    assert!(!wins(&a, &id, "refresh").await, "another's claim was ended");
    b.end_failed_refresh(&live).await.unwrap();
    assert!(wins(&a, &id, "refresh").await, "its own claim was not");
}

/// A claim made from a read older than the session moves to the version the
/// session holds and hands that session back, so the claim names the token
/// the winner presents: a replica reading that version then sees the refresh
/// in flight instead of a finished one it may take over.
#[tokio::test]
async fn test_a_stale_claim_names_the_version_it_refreshes() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    a.replace_tokens(
        &id,
        &"refresh-1".into(),
        "access-2".into(),
        Some("refresh-2".into()),
        test_claims(),
    )
    .await
    .unwrap();

    match a
        .claim_refresh(&id, &"refresh-1".into(), LONG, always)
        .await
        .unwrap()
    {
        RefreshClaim::Claimed(session, _) => {
            assert!(session.holds_refresh_token(&"refresh-2".into()));
        }
        other => panic!("the stale read did not win: {other:?}"),
    }
    assert!(
        !wins(&b, &id, "refresh-2").await,
        "the refresh of refresh-2 is in flight"
    );
}

/// A stale read whose session holds a newer version that needs no refresh
/// gets that session back and claims nothing for it: the next caller holding
/// that version wins its refresh at once.
#[tokio::test]
async fn test_a_stale_claim_does_not_claim_a_usable_version() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    a.replace_tokens(
        &id,
        &"refresh-1".into(),
        "access-2".into(),
        Some("refresh-2".into()),
        test_claims(),
    )
    .await
    .unwrap();

    match a
        .claim_refresh(&id, &"refresh-1".into(), LONG, |_| false)
        .await
        .unwrap()
    {
        RefreshClaim::Current(session) => assert_eq!(session.bearer(), "access-2"),
        other => panic!("a usable version was claimed: {other:?}"),
    }
    assert!(
        wins(&b, &id, "refresh-2").await,
        "refresh-2 was left claimed"
    );
}

/// A claim for a session that ended reports it, not a refresh to make.
#[tokio::test]
async fn test_a_claim_on_an_ended_session_reports_it() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    s.destroy_session(&id).await.unwrap();
    assert!(matches!(
        s.claim_refresh(&id, &"refresh".into(), LONG, always)
            .await
            .unwrap(),
        RefreshClaim::Ended
    ));
}

/// A completed refresh does not hold the next one: a token it returned can
/// itself be near its end (capped by an approaching step-up or issuer-session
/// expiry), and the refresh of that new version is claimed at once rather
/// than waiting out the earlier claim.
#[tokio::test]
async fn test_a_completed_refresh_does_not_hold_the_next() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    assert!(wins(&a, &id, "refresh-1").await);
    a.replace_tokens(
        &id,
        &"refresh-1".into(),
        "access-2".into(),
        Some("refresh-2".into()),
        test_claims(),
    )
    .await
    .unwrap();

    assert!(wins(&b, &id, "refresh-2").await);
    assert!(
        !wins(&a, &id, "refresh-2").await,
        "the new claim has one holder too"
    );
}

/// A refresh in flight keeps its claim: neither a replica reading the same
/// version nor one holding an older, stale read takes it over, so the
/// version being rotated is never presented twice.
#[tokio::test]
async fn test_a_refresh_in_flight_is_not_taken_over() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session(
            "access-1".into(),
            Some("refresh-1".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    assert!(wins(&a, &id, "refresh-1").await);
    assert!(!wins(&b, &id, "refresh-1").await);
    assert!(
        !wins(&b, &id, "refresh-0").await,
        "a stale read does not take over"
    );
    assert!(
        !wins(&b, &id, "refresh-1").await,
        "the in-flight claim survived the stale attempt"
    );
}

/// A refresh claim held across a store restart keeps holding: another
/// replica (or the restarted one) does not present the version in flight.
#[tokio::test]
async fn test_a_refresh_claim_outlives_the_replicas() {
    let backend = memory();
    let (id, _) = build(backend.clone(), LONG, LONG)
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    assert!(wins(&build(backend.clone(), LONG, LONG), &id, "refresh").await);
    assert!(!wins(&build(backend, LONG, LONG), &id, "refresh").await);
}

// ── Sessions ──

#[tokio::test]
async fn test_create_and_get_session() {
    let s = store();
    let (id, csrf) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();

    let got = s.get_session(&id).await.unwrap().expect("session exists");
    assert_eq!(got.bearer(), "access");
    assert_eq!(got.csrf_token, csrf);
    assert_eq!(got.claims.sub, "up_01HY000000000000000000");
}

#[tokio::test]
async fn test_create_session_with_refresh_token() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    let got = s.get_session(&id).await.unwrap().unwrap();
    assert_eq!(
        got.refresh_token.as_ref().map(ExposeSecret::expose_secret),
        Some("refresh")
    );
}

#[tokio::test]
async fn test_nonexistent_session() {
    let s = store();
    assert!(s.get_session("nope").await.unwrap().is_none());
}

#[tokio::test]
async fn test_destroy_session() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    s.destroy_session(&id).await.unwrap();
    assert!(s.get_session(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn test_destroy_nonexistent_is_noop() {
    let s = store();
    s.destroy_session("nope").await.unwrap();
}

#[tokio::test]
async fn test_destroy_twice_is_idempotent() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    s.destroy_session(&id).await.unwrap();
    s.destroy_session(&id).await.unwrap();
    assert!(s.get_session(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn test_get_session_updates_last_access() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    let first = s.get_session(&id).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let second = s.get_session(&id).await.unwrap().unwrap();
    assert!(second.last_access > first.last_access);
    assert_eq!(
        second.created_at, first.created_at,
        "creation does not move"
    );
}

/// Reads are the common case, so a read inside the refresh threshold must not
/// cost a write to the shared store.
#[tokio::test]
async fn test_a_read_within_half_the_window_writes_nothing() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, Duration::from_secs(3600));
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    let after_create = probe.writes();

    for _ in 0..5 {
        assert!(s.get_session(&id).await.unwrap().is_some());
    }
    assert_eq!(
        probe.writes(),
        after_create,
        "five reads inside the window cost no write"
    );
}

/// Past the threshold the window is pushed out, or a session in steady use
/// would expire mid-use. A 2 s window read at 1.2 s leaves 800 ms for a
/// loaded test host to oversleep: a 100 ms window expired there.
#[tokio::test]
async fn test_a_read_past_half_the_window_refreshes_it() {
    let probe = Arc::new(Probe::new());
    let s = build(probe.clone(), LONG, Duration::from_secs(2));
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    let after_create = probe.writes();

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(s.get_session(&id).await.unwrap().is_some());
    assert_eq!(
        probe.writes(),
        after_create + 1,
        "the window was pushed out"
    );

    // And the session outlives the original window because of it.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(s.get_session(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_create_multiple_sessions_unique_ids() {
    let s = store();
    let (a, _) = s
        .create_session("a".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    let (b, _) = s
        .create_session("b".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    assert_ne!(a, b);
    assert_eq!(s.get_session(&a).await.unwrap().unwrap().bearer(), "a");
    assert_eq!(s.get_session(&b).await.unwrap().unwrap().bearer(), "b");
}

#[tokio::test]
async fn test_session_id_is_hex_of_32_bytes() {
    let s = store();
    let (id, csrf) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    for token in [&id, &csrf] {
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }
    assert_ne!(id, csrf, "the CSRF token is not the session id");
}

// ── Expiry ──

/// The idle window is the entry's lifetime: an untouched session disappears.
#[tokio::test]
async fn test_session_expires_when_idle() {
    let s = build(memory(), LONG, Duration::from_millis(50));
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(s.get_session(&id).await.unwrap().is_none());
}

/// Use keeps a session alive against the idle window: five uses 150ms apart
/// span 750ms, well past a 400ms window, and each gap leaves 250ms of margin
/// for a loaded test host.
#[tokio::test]
async fn test_use_pushes_the_idle_window_out() {
    let s = build(memory(), LONG, Duration::from_millis(400));
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            s.get_session(&id).await.unwrap().is_some(),
            "a session used every 150ms must survive a 400ms idle window"
        );
    }
}

/// The absolute deadline is not the idle one: a session in constant use still
/// ends. Without this the idle refresh would keep a session alive forever.
#[tokio::test]
async fn test_session_expires_at_max_age_despite_use() {
    let max_age = Duration::from_millis(200);
    let s = build(memory(), max_age, LONG);
    // Taken before the session exists, so the elapsed time bounds its age
    // from above: a slow machine can skip a "still young" check, never fail it.
    let start = std::time::Instant::now();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    for _ in 0..3 {
        let read = s.get_session(&id).await.unwrap();
        if start.elapsed() < max_age {
            assert!(read.is_some(), "still young");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Already past max_age: no further wait is needed.
    let left = max_age.checked_sub(start.elapsed()).unwrap_or_default();
    tokio::time::sleep(left + Duration::from_millis(50)).await;
    assert!(s.get_session(&id).await.unwrap().is_none(), "past max_age");
}

/// A session refused for age is also removed, not left for the next reader.
#[tokio::test]
async fn test_expired_session_is_deleted_not_just_hidden() {
    let backend = memory();
    let s = build(backend.clone(), Duration::from_millis(40), LONG);
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(s.get_session(&id).await.unwrap().is_none());
    assert!(
        backend
            .read_ceremony_state(SESSIONS, &stored_under(&id))
            .await
            .unwrap()
            .is_none(),
        "the entry is gone from the store"
    );
}

// ── Pending authorizations ──

/// The configured lifetime is the one a half-finished login actually gets.
/// Deployments set this to fit their login path, so a value that were read
/// but not applied would be worse than none: it would read as enforced.
#[tokio::test]
async fn test_pending_expires_on_its_configured_ttl() {
    let s = BffSessionStore::new(memory(), LONG, LONG, Duration::from_millis(50));
    let state = s
        .store_pending("verifier".into(), "nonce".into(), "/dashboard".into(), CONN)
        .await
        .unwrap();

    assert!(
        s.take_pending(&state, CONN).await.unwrap().is_some(),
        "still inside the window"
    );

    let state = s
        .store_pending("verifier".into(), "nonce".into(), "/dashboard".into(), CONN)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        s.take_pending(&state, CONN).await.unwrap().is_none(),
        "a callback arriving after the configured window gets nothing"
    );
}

/// A longer configured window really does keep the authorization alive: the
/// test above would also pass if the TTL were hardcoded to something short.
#[tokio::test]
async fn test_a_longer_configured_ttl_outlives_the_old_default() {
    let s = BffSessionStore::new(memory(), LONG, LONG, LONG);
    let state = s
        .store_pending("verifier".into(), "nonce".into(), "/dashboard".into(), CONN)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(s.take_pending(&state, CONN).await.unwrap().is_some());
}

#[tokio::test]
async fn test_store_pending_returns_unique_state() {
    let s = store();
    let a = s
        .store_pending("v1".into(), "n1".into(), "/a".into(), CONN)
        .await
        .unwrap();
    let b = s
        .store_pending("v2".into(), "n2".into(), "/b".into(), CONN)
        .await
        .unwrap();
    assert_ne!(a, b);
}

#[tokio::test]
async fn test_take_pending_returns_what_was_stored() {
    let s = store();
    let state = s
        .store_pending(
            "verifier".into(),
            "nonce".into(),
            "/after-login".into(),
            CONN,
        )
        .await
        .unwrap();
    let taken = s
        .take_pending(&state, CONN)
        .await
        .unwrap()
        .expect("pending");
    assert_eq!(taken.code_verifier.expose_secret(), "verifier");
    assert_eq!(taken.nonce, "nonce");
    assert_eq!(taken.redirect_url, "/after-login");
}

/// A pending sign-in is found only under the binding it was started with,
/// and asking under another does not consume it: a replica of that binding
/// still completes it.
#[tokio::test]
async fn test_a_pending_sign_in_is_found_only_under_its_binding() {
    let s = store();
    let state = s
        .store_pending("v".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();
    assert!(s.take_pending(&state, "another").await.unwrap().is_none());
    assert!(s.take_pending(&state, CONN).await.unwrap().is_some());
}

/// A session keeps the connection it was made under, for the BFF to compare.
#[tokio::test]
async fn test_a_session_keeps_its_connection() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    assert_eq!(s.get_session(&id).await.unwrap().unwrap().connection, CONN);
}

#[tokio::test]
async fn test_take_pending_consumes_it() {
    let s = store();
    let state = s
        .store_pending("v".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();
    assert!(s.take_pending(&state, CONN).await.unwrap().is_some());
    assert!(
        s.take_pending(&state, CONN).await.unwrap().is_none(),
        "a second callback with the same state gets nothing"
    );
}

#[tokio::test]
async fn test_take_pending_nonexistent() {
    let s = store();
    assert!(
        s.take_pending("never-issued", CONN)
            .await
            .unwrap()
            .is_none()
    );
}

/// The replay this protects against arrives at two replicas at once. Exactly
/// one of them may proceed.
#[tokio::test]
async fn test_take_pending_is_claimed_once_across_replicas() {
    let (a, b) = replica_pair();
    let state = a
        .store_pending("v".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();

    let (first, second) = tokio::join!(a.take_pending(&state, CONN), b.take_pending(&state, CONN));
    let winners = [first.unwrap().is_some(), second.unwrap().is_some()]
        .iter()
        .filter(|w| **w)
        .count();
    assert_eq!(winners, 1, "exactly one replica may consume the state");
}

// ── Across replicas ──

/// The gap itself: login lands on one replica, the callback on another.
#[tokio::test]
async fn test_session_created_on_one_replica_is_readable_on_another() {
    let (a, b) = replica_pair();
    let (id, csrf) = a
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();

    let got = b.get_session(&id).await.unwrap().expect("visible on B");
    assert_eq!(got.bearer(), "access");
    assert_eq!(got.csrf_token, csrf);
}

#[tokio::test]
async fn test_pending_stored_on_one_replica_is_taken_on_another() {
    let (a, b) = replica_pair();
    let state = a
        .store_pending("verifier".into(), "nonce".into(), "/done".into(), CONN)
        .await
        .unwrap();
    let taken = b
        .take_pending(&state, CONN)
        .await
        .unwrap()
        .expect("visible on B");
    assert_eq!(taken.code_verifier.expose_secret(), "verifier");
}

/// Logout must end the session everywhere, not only where it was called.
#[tokio::test]
async fn test_logout_on_one_replica_ends_the_session_on_another() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    a.destroy_session(&id).await.unwrap();
    assert!(b.get_session(&id).await.unwrap().is_none());
}

/// A replica that starts later serves sessions opened before it existed —
/// what a rolling update does.
#[tokio::test]
async fn test_a_replica_started_later_sees_existing_sessions() {
    let backend: Arc<dyn CeremonyStateStore> = memory();
    let old = build(backend.clone(), LONG, LONG);
    let (id, _) = old
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    drop(old);

    let fresh = build(backend, LONG, LONG);
    assert!(fresh.get_session(&id).await.unwrap().is_some());
}

// ── Failure is reported, not disguised ──

/// An id of the shape the store issues, so the call reaches the backend
/// instead of stopping at the shape check.
fn plausible_id() -> String {
    "a".repeat(64)
}

#[tokio::test]
async fn test_unreachable_store_is_an_error_not_an_empty_store() {
    let s = build(Arc::new(Probe::broken()), LONG, LONG);
    assert!(matches!(
        s.get_session(&plausible_id()).await,
        Err(SessionStoreError::Backend(_))
    ));
    assert!(matches!(
        s.create_session("a".into(), None, test_claims(), CONN)
            .await,
        Err(SessionStoreError::Backend(_))
    ));
    assert!(matches!(
        s.destroy_session(&plausible_id()).await,
        Err(SessionStoreError::Backend(_))
    ));
}

/// The dangerous one: a broken store must not let a pending authorization
/// look freshly claimable, nor a refresh look unclaimed.
#[tokio::test]
async fn test_unreachable_store_does_not_hand_out_a_pending_authorization() {
    let s = build(Arc::new(Probe::broken()), LONG, LONG);
    assert!(matches!(
        s.claim_refresh(&plausible_id(), &"refresh".into(), LONG, always)
            .await,
        Err(SessionStoreError::Backend(_))
    ));
    assert!(matches!(
        s.take_pending(&plausible_id(), CONN).await,
        Err(SessionStoreError::Backend(_))
    ));
    assert!(matches!(
        s.store_pending("v".into(), "n".into(), "/".into(), CONN)
            .await,
        Err(SessionStoreError::Backend(_))
    ));
}

#[tokio::test]
async fn test_unreadable_value_is_an_error_not_a_missing_session() {
    let backend = memory();
    let id = plausible_id();
    backend
        .put_ceremony_state(SESSIONS, &stored_under(&id), b"not json", LONG)
        .await
        .unwrap();
    let s = build(backend, LONG, LONG);
    assert!(matches!(
        s.get_session(&id).await,
        Err(SessionStoreError::Corrupt(_))
    ));
}

/// Records of earlier shapes stay in the store while replicas are replaced.
/// A new replica must not read them: not as a session (503 for its user),
/// not as a sign-in to complete. They are another namespace and expire there.
#[tokio::test]
async fn test_records_of_the_previous_shape_are_not_read() {
    let backend = memory();
    let id = plausible_id();
    let previous_session = serde_json::json!({
        "access_token": "a",
        "refresh_token": null,
        "claims": test_claims(),
        "csrf_token": "c",
        "created_at": Timestamp::now(),
        "last_access": Timestamp::now(),
        "connection": CONN,
    });
    let previous_pending = serde_json::json!({
        "code_verifier": "v",
        "nonce": "n",
        "redirect_url": "/",
        "created_at": Timestamp::now(),
    });
    for (namespace, key, value) in [
        ("bff_session_2", stored_under(&id), &previous_session),
        (
            "bff_pending_3",
            pending_key(CONN, &issued(&id).unwrap()),
            &previous_pending,
        ),
    ] {
        backend
            .put_ceremony_state(namespace, &key, &serde_json::to_vec(value).unwrap(), LONG)
            .await
            .unwrap();
    }
    let s = build(backend, LONG, LONG);
    assert!(s.get_session(&id).await.unwrap().is_none());
    assert!(s.take_pending(&id, CONN).await.unwrap().is_none());
}

// ── Keys and redaction ──

/// Sessions and pending authorizations share one store; their records must
/// not be read as each other.
#[tokio::test]
async fn test_a_pending_state_is_not_readable_as_a_session() {
    let (a, _b) = replica_pair();
    let state = a
        .store_pending("v".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();
    assert!(a.get_session(&state).await.unwrap().is_none());
}

/// The id comes from a cookie, so it is client input. Anything that is not
/// the shape we issue is refused before it reaches the store.
#[tokio::test]
async fn test_a_client_supplied_id_of_the_wrong_shape_never_reaches_the_store() {
    let backend = memory();
    let s = build(backend.clone(), LONG, LONG);

    // Planted under the key such an id would produce, to show it is not read.
    backend
        .put_ceremony_state(SESSIONS, &"../other".into(), b"{}", LONG)
        .await
        .unwrap();

    for bogus in ["", "short", "../other", &"g".repeat(64), &"a".repeat(65)] {
        assert!(
            s.get_session(bogus).await.unwrap().is_none(),
            "accepted {bogus:?}"
        );
        assert!(s.take_pending(bogus, CONN).await.unwrap().is_none());
    }
}

/// The check must not reject what the store itself issues.
#[tokio::test]
async fn test_issued_ids_pass_the_shape_check() {
    let s = store();
    let (id, _) = s
        .create_session("access".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    assert!(s.get_session(&id).await.unwrap().is_some());

    let state = s
        .store_pending("v".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();
    assert!(s.take_pending(&state, CONN).await.unwrap().is_some());
}

#[test]
fn test_debug_hides_the_tokens() {
    let session = BffSession {
        access_token: SecretString::from("super-secret-access"),
        refresh_token: Some(SecretString::from("super-secret-refresh")),
        claims: test_claims(),
        csrf_token: "super-secret-csrf".into(),
        created_at: Timestamp::now(),
        last_access: Timestamp::now(),
        connection: CONN.into(),
        token_refused: false,
    };
    let rendered = format!("{session:?}");
    assert!(!rendered.contains("super-secret"), "{rendered}");
    assert!(rendered.contains("REDACTED"));
    assert!(
        rendered.contains("up_01HY000000000000000000"),
        "the subject stays, so a log still identifies the session"
    );
}

/// The tokens and the PKCE verifier survive the shared store as their
/// values: another replica reads back exactly what was written.
#[tokio::test]
async fn test_secrets_round_trip_through_the_store() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session(
            "access-value".into(),
            Some("refresh-value".into()),
            test_claims(),
            CONN,
        )
        .await
        .unwrap();
    let got = b.get_session(&id).await.unwrap().unwrap();
    assert_eq!(got.bearer(), "access-value");
    assert_eq!(
        got.refresh_token.as_ref().map(ExposeSecret::expose_secret),
        Some("refresh-value")
    );
    let state = a
        .store_pending("verifier-value".into(), "n".into(), "/".into(), CONN)
        .await
        .unwrap();
    let taken = b.take_pending(&state, CONN).await.unwrap().unwrap();
    assert_eq!(taken.code_verifier.expose_secret(), "verifier-value");
}

/// A refreshed access token carries no profile claims: the session keeps the
/// ones the sign-in's ID token gave, and takes everything else anew.
#[test]
fn test_refreshed_claims_keep_the_profile() {
    let previous = SessionClaims {
        name: Some("Ada".into()),
        groups: Some(vec!["ops".into()]),
        ..test_claims()
    };
    let fresh = SessionClaims {
        email: None,
        jti: "tok_new".into(),
        exp: 42,
        ..test_claims()
    };
    let refreshed = fresh.refreshed(&previous);
    assert_eq!(refreshed.jti, "tok_new");
    assert_eq!(refreshed.exp, 42);
    assert_eq!(refreshed.email, previous.email);
    assert_eq!(refreshed.name.as_deref(), Some("Ada"));
    assert_eq!(refreshed.groups, Some(vec!["ops".to_owned()]));
}

/// A logout of one issuer session ends its sessions on every replica and no
/// other session; recording it twice changes nothing.
#[tokio::test]
async fn test_an_issuer_session_logout_ends_its_sessions_only() {
    let (a, b) = replica_pair();
    let claims = test_claims();
    let other = SessionClaims {
        sid: "sess_other".into(),
        ..test_claims()
    };
    let other_issuer = SessionClaims {
        iss: "https://other.sid.example.com".into(),
        ..test_claims()
    };
    // Replicas recording the same logout at once, and a repeat, all leave it
    // recorded.
    let (first, second) = tokio::join!(
        a.record_issuer_logout(&claims.iss, &claims.sid),
        b.record_issuer_logout(&claims.iss, &claims.sid),
    );
    first.unwrap();
    second.unwrap();
    a.record_issuer_logout(&claims.iss, &claims.sid)
        .await
        .unwrap();
    assert!(b.ended_by_issuer(&claims).await.unwrap());
    assert!(!b.ended_by_issuer(&other).await.unwrap());
    assert!(!b.ended_by_issuer(&other_issuer).await.unwrap());
}

/// An API's refusal marks the session that still holds the refused token,
/// on every replica, and a refresh that replaces the token clears it.
#[tokio::test]
async fn test_a_refusal_marks_the_session_holding_the_token() {
    let (a, b) = replica_pair();
    let (id, _) = a
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    assert_eq!(
        a.mark_token_refused(&id, &"access".into()).await.unwrap(),
        TokenRefusal::Marked
    );
    assert!(b.get_session(&id).await.unwrap().unwrap().token_refused);
    // A repeat changes nothing.
    assert_eq!(
        b.mark_token_refused(&id, &"access".into()).await.unwrap(),
        TokenRefusal::Marked
    );
    assert!(matches!(
        b.replace_tokens(
            &id,
            &"refresh".into(),
            "access-2".into(),
            Some("refresh-2".into()),
            test_claims(),
        )
        .await
        .unwrap(),
        TokenReplacement::Replaced
    ));
    assert!(!a.get_session(&id).await.unwrap().unwrap().token_refused);
}

/// A refusal of a token the session no longer holds, a refusal naming
/// another session and one for a session that ended change nothing: a late
/// answer of an earlier call never marks a refresh or a new sign-in.
#[tokio::test]
async fn test_a_late_refusal_marks_nothing_newer() {
    let s = store();
    let (refreshed, _) = s
        .create_session("access".into(), Some("refresh".into()), test_claims(), CONN)
        .await
        .unwrap();
    s.replace_tokens(
        &refreshed,
        &"refresh".into(),
        "access-2".into(),
        Some("refresh-2".into()),
        test_claims(),
    )
    .await
    .unwrap();
    assert_eq!(
        s.mark_token_refused(&refreshed, &"access".into())
            .await
            .unwrap(),
        TokenRefusal::Superseded
    );
    assert!(
        !s.get_session(&refreshed)
            .await
            .unwrap()
            .unwrap()
            .token_refused
    );

    let (other, _) = s
        .create_session("access-other".into(), None, test_claims(), CONN)
        .await
        .unwrap();
    assert_eq!(
        s.mark_token_refused(&other, &"access".into())
            .await
            .unwrap(),
        TokenRefusal::Superseded
    );
    s.destroy_session(&other).await.unwrap();
    assert_eq!(
        s.mark_token_refused(&other, &"access-other".into())
            .await
            .unwrap(),
        TokenRefusal::Ended
    );
}
