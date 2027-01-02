// SPDX-License-Identifier: AGPL-3.0-only
//! A host's own table beside CE's in one SQL database: its mutation is
//! finalized like every storage mutation, in its own transaction. Its row
//! commits only together with the audit record, the operation completion
//! and the fence check, or not at all.
//!
//! PostgreSQL needs the SID test stack (port 54399, or
//! `SID_STORAGE_TEST_DATABASE_URL`); SQLite runs in memory.
#![cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]

use sid_core::Error;
use sid_core::models::binding_disclosure::{
    BindingDisclosureDecisionId, BindingDisclosureReplacement, DisclosureCommit,
};
use sid_core::models::consent::{ClaimType, ConsentId, ConsentMode, ConsentRecord, ConsentStatus};
use sid_core::models::credential::CredentialStatus;
use sid_core::models::{
    ActorFence, AuditEntry, BindingScope, Credential, CredentialId, CredentialType, ExternalSignIn,
    MutationContext, OperationCompletion, OperationKey, PasswordResetSession, PatId, PatStatus,
    PersonalAccessToken, Principal, PrincipalAssignmentFence, PrincipalId, Profile, ProfileId,
    ProfileStatus, ProvisioningConnectorId, ProvisioningCredentialId, ResetSessionId,
    ResetSessionStatus, RevocationReason, Session, SessionEnd, SessionId, UpstreamIdentity,
    UpstreamIdentityId, UpstreamProtocol, UpstreamProvider,
};
use sid_plugin::AuditLog;
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

/// The host table the scenarios write.
const CREATE_HOST_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS host_mutation_items (id TEXT PRIMARY KEY)";

fn chain() -> String {
    format!("host:{}", Uuid::now_v7())
}

fn audit(id: &str) -> MutationContext {
    AuditEntry::system("host.item_created", id).into()
}

fn keyed(id: &str, namespace: &str, key: &OperationKey) -> MutationContext {
    audit(id).with_operation(OperationCompletion::new(
        namespace,
        key.clone(),
        "host.item_created",
        b"inputs",
        id.as_bytes().to_vec(),
    ))
}

/// A fence of a connector that does not exist: it never holds.
fn stale_fence() -> ActorFence {
    ActorFence::Connector {
        connector: ProvisioningConnectorId::generate(),
        revision: 0,
        credential: ProvisioningCredentialId::generate(),
    }
}

/// What a host ends in its own transaction.
#[derive(Clone, Copy)]
enum Release {
    Principal(PrincipalId),
    FederatedSessions,
    Access,
}

/// A host transaction on one backend: the release, then the host's own
/// finalization under the context it filled.
trait HostRelease {
    fn storage(&self) -> &dyn StorageBackend;

    async fn release(
        &self,
        release: Release,
        profile: ProfileId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>, Error>;
}

/// A replacement of the disclosure to `recipient` reviewed over `reviewed`.
fn disclosure(recipient: &BindingScope, reviewed: u64) -> BindingDisclosureReplacement {
    BindingDisclosureReplacement {
        recipient: recipient.clone(),
        reviewed_revision: reviewed,
        source: vec![4, 5, 6],
        sealed: vec![7; 40],
        absent: Vec::new(),
    }
}

/// A Profile signed in both by a trusted issuer and with its own
/// credential, holding a PAT, a consent, an approved disclosure and a linked
/// upstream account.
struct Holder {
    profile: ProfileId,
    principal: PrincipalId,
    federated: SessionId,
    granted: SessionId,
    local: SessionId,
    pat: PatId,
    credential: CredentialId,
    consent: ConsentId,
    recipient: BindingScope,
    reset: ResetSessionId,
    linked: UpstreamIdentityId,
}

impl Holder {
    async fn create(storage: &dyn StorageBackend) -> Self {
        let tag = Uuid::now_v7().simple().to_string();
        let profile = Profile::new(Some(&format!("holder-{tag}")));
        storage
            .create_profile(&profile, audit("profile"))
            .await
            .unwrap();
        let principal = Principal::new_federated_subject(
            profile.id,
            "https://sid.example.com/i/issuer",
            &Uuid::now_v7().to_string(),
        );
        storage
            .save_principal(&principal, audit("principal"))
            .await
            .unwrap();
        let session = |external, authenticated_by| {
            let expires = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
            let mut session = Session::new(profile.id, None, expires);
            session.external_sign_in = external;
            session.authenticated_by = authenticated_by;
            session
        };
        let federated = session(Some(ExternalSignIn::Federated), None);
        let granted = session(Some(ExternalSignIn::Federated), Some(federated.id));
        let local = session(None, None);
        for session in [&federated, &granted, &local] {
            storage
                .create_session(session, audit("session"))
                .await
                .unwrap();
        }
        let pat = PersonalAccessToken::new(
            profile.id,
            "ci",
            format!("hash{tag}"),
            format!("sid_{}", &tag[..8]),
            vec!["openid".to_owned()],
        );
        storage.create_pat(&pat, None, audit("pat")).await.unwrap();
        let credential = Credential::new(profile.id, CredentialType::Totp, vec![7u8; 20], None);
        storage
            .create_credential(&credential, audit("credential"))
            .await
            .unwrap();
        let mut consent = ConsentRecord::new(profile.id, format!("rp-{tag}"));
        consent.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
        consent.as_requested().unwrap().grant();
        storage
            .create_consent(&consent, audit("consent"))
            .await
            .unwrap();
        let recipient = BindingScope::try_from(format!("org-{tag}")).unwrap();
        let approved = storage
            .commit_binding_disclosure(
                profile.id,
                &disclosure(&recipient, 0),
                BindingDisclosureDecisionId(Uuid::now_v7()),
                &[],
                jiff::Timestamp::now(),
                audit("disclosure"),
            )
            .await
            .unwrap();
        assert_eq!(approved, DisclosureCommit::Committed);
        let address = format!("holder-{tag}@sid.example.com");
        let reset = PasswordResetSession::new(
            profile.id,
            address.clone(),
            address,
            sid_core::models::BoundPage::own(
                "https://sid.example.com/account/reset/new".parse().unwrap(),
            ),
            [0xA7; 32],
        );
        storage
            .create_reset_session(&reset, audit("reset"))
            .await
            .unwrap();
        assert!(
            storage
                .verify_reset_session(reset.id, audit("reset"))
                .await
                .unwrap()
        );
        let provider = UpstreamProvider::new(
            format!("idp-{}", Uuid::now_v7().simple()),
            UpstreamProtocol::Oidc,
            "client",
            sid_keys::EncryptedField {
                ciphertext: vec![7; 32],
                nonce: [3; 12],
                key_version: 1,
                context: "upstream:test".into(),
            },
        );
        storage
            .create_upstream_provider(&provider, audit("provider"))
            .await
            .unwrap();
        let linked = UpstreamIdentity::new(profile.id, provider.id, Uuid::now_v7().to_string());
        storage
            .create_upstream_identity(&linked, audit("linked"))
            .await
            .unwrap();
        Self {
            profile: profile.id,
            principal: principal.id,
            federated: federated.id,
            granted: granted.id,
            local: local.id,
            pat: pat.id,
            credential: credential.id,
            consent: consent.id,
            recipient,
            reset: reset.id,
            linked: linked.id,
        }
    }

    /// Whether its principal, federated, granted and local sessions stand,
    /// and whether its PAT, credential, consent, approved disclosure, verified
    /// password reset and upstream link are all usable; they change together
    /// or not at all.
    async fn standing(&self, storage: &dyn StorageBackend) -> [bool; 5] {
        let session = async |id| storage.get_session(id).await.unwrap().is_some();
        let own = [
            storage.get_pat(self.pat).await.unwrap().unwrap().status == PatStatus::Active,
            storage
                .get_credentials_by_profile(self.profile, None)
                .await
                .unwrap()
                .iter()
                .any(|c| c.id == self.credential && c.status == CredentialStatus::Active),
            storage
                .get_consent(self.consent)
                .await
                .unwrap()
                .unwrap()
                .status
                == ConsentStatus::Active,
            storage
                .approved_binding_disclosure(self.profile, &self.recipient)
                .await
                .unwrap()
                .is_some(),
            storage
                .get_reset_session(self.reset)
                .await
                .unwrap()
                .unwrap()
                .status
                == ResetSessionStatus::Verified,
            storage
                .list_upstream_identities_by_profile(self.profile)
                .await
                .unwrap()
                .iter()
                .any(|i| i.id == self.linked),
        ];
        assert!(own.iter().all(|active| *active == own[0]), "{own:?}");
        [
            storage
                .get_principals_by_profile(self.profile)
                .await
                .unwrap()
                .iter()
                .any(|p| p.id == self.principal),
            session(self.federated).await,
            session(self.granted).await,
            session(self.local).await,
            own[0],
        ]
    }
}

/// Each release ends exactly what it names, with the work each ended session
/// owes, and only for its Profile, which stays active; a finalization the
/// host's fence refuses leaves everything standing. Bug prevented: a host
/// recording a withdrawn sign-in whose sessions or credentials survive it, or
/// a withdrawn federated sign-in taking the local one with it.
async fn a_release_commits_with_the_host_and_ends_what_it_names(host: &impl HostRelease) {
    let storage = host.storage();
    let neighbour = Holder::create(storage).await;
    for (release, left, ended_count) in [
        (None, [false, true, true, true, true], 0),
        (
            Some(Release::FederatedSessions),
            [true, false, false, true, true],
            2,
        ),
        (Some(Release::Access), [true, false, false, false, false], 3),
    ] {
        let holder = Holder::create(storage).await;
        let release = release.unwrap_or(Release::Principal(holder.principal));
        let end = SessionEnd::new(RevocationReason::Admin, "host");

        let refused = host
            .release(
                release,
                holder.profile,
                &end,
                audit("release").fenced_by(stale_fence()),
            )
            .await;
        assert!(refused.is_err(), "a stale fence committed");
        assert_eq!(holder.standing(storage).await, [true; 5]);

        let ended = host
            .release(release, holder.profile, &end, audit("release"))
            .await
            .unwrap();
        assert_eq!(holder.standing(storage).await, left);
        assert_eq!(ended.len(), ended_count);
        for session in &ended {
            for owed in end.owed_by(session, &Default::default()) {
                assert!(storage.get_work(owed.id).await.unwrap().is_some());
            }
        }
        let profile = storage.get_profile(holder.profile).await.unwrap().unwrap();
        assert_eq!(profile.status, ProfileStatus::Active);
    }
    assert_eq!(neighbour.standing(storage).await, [true; 5]);
}

/// Ending a Profile's access ends the approved disclosure but keeps its
/// revision, a confirmation the former holder made before and that arrives
/// after commits nothing even over that revision, and the next holder's own
/// commits the revision after. Bug prevented: a former holder's delayed
/// confirmation deciding what the next one discloses.
async fn a_late_confirmation_of_a_former_holder_commits_nothing(host: &impl HostRelease) {
    let storage = host.storage();
    let holder = Holder::create(storage).await;
    let assignment = async || {
        let held = storage
            .get_principals_by_profile(holder.profile)
            .await
            .unwrap();
        let principal = held.iter().find(|p| p.id == holder.principal).unwrap();
        PrincipalAssignmentFence::of(&principal.entity()).unwrap()
    };
    let confirm = async |assignment| {
        storage
            .commit_binding_disclosure(
                holder.profile,
                &disclosure(&holder.recipient, 1),
                BindingDisclosureDecisionId(Uuid::now_v7()),
                &[],
                jiff::Timestamp::now(),
                audit("disclosure").fenced_by(ActorFence::Assignment(assignment)),
            )
            .await
    };
    let former = assignment().await;
    let end = SessionEnd::new(RevocationReason::Admin, "host");
    host.release(Release::Access, holder.profile, &end, audit("release"))
        .await
        .unwrap();

    let late = confirm(former).await;
    assert!(matches!(late, Err(Error::Fenced(_))), "{late:?}");
    let held = storage
        .binding_disclosure(holder.profile, &holder.recipient)
        .await
        .unwrap()
        .unwrap();
    assert!(held.approved().is_none());
    assert_eq!(held.revision(), 1);

    assert_eq!(
        confirm(assignment().await).await.unwrap(),
        DisclosureCommit::Committed
    );
    let held = storage
        .approved_binding_disclosure(holder.profile, &holder.recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.revision, 2);
}

#[cfg(feature = "storage-pg")]
mod postgres {
    use super::*;
    use sid_storage::PostgresBackend;
    use sid_storage::audit_log::PostgresAuditLog;
    use sqlx::PgPool;

    async fn backend() -> PostgresBackend {
        sid_storage::testing::prepared_storage_postgres().await
    }

    async fn pool() -> PgPool {
        let pool = backend().await.pool().clone();
        // Concurrent `CREATE TABLE IF NOT EXISTS` races on PostgreSQL's
        // catalog: the scenarios create the table one at a time.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(7262)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(CREATE_HOST_TABLE)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        pool
    }

    /// Insert host row `id` and finalize the transaction under `ctx`.
    async fn write(
        pool: &PgPool,
        chain: &str,
        id: &str,
        ctx: MutationContext,
    ) -> Result<(), Error> {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO host_mutation_items (id) VALUES ($1)")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        PostgresBackend::audit_in_tx(&mut tx, chain, ctx).await?;
        tx.commit().await.unwrap();
        Ok(())
    }

    async fn exists(pool: &PgPool, id: &str) -> bool {
        sqlx::query("SELECT 1 FROM host_mutation_items WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_some()
    }

    // The host row commits with its audit record, which reads back and
    // verifies in its chain.
    #[tokio::test]
    async fn a_host_mutation_commits_with_its_audit() {
        let pool = pool().await;
        let (chain, id) = (chain(), Uuid::now_v7().to_string());
        write(&pool, &chain, &id, audit(&id)).await.unwrap();
        assert!(exists(&pool, &id).await);
        let log = PostgresAuditLog::new(pool.clone());
        let records = log.query(&chain, None, None).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].action, "host.item_created");
        assert!(log.verify_chain(&chain).await.unwrap().valid);
    }

    // Regression guard: a retry under a completed operation key and a write
    // whose fence no longer holds commit neither the host row nor an audit
    // record.
    #[tokio::test]
    async fn a_refused_finalization_rolls_the_host_row_back() {
        let pool = pool().await;
        let (chain, namespace) = (chain(), format!("host:{}", Uuid::now_v7()));
        let key = OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
        let first = Uuid::now_v7().to_string();
        write(&pool, &chain, &first, keyed(&first, &namespace, &key))
            .await
            .unwrap();
        let retry = Uuid::now_v7().to_string();
        let refused = write(&pool, &chain, &retry, keyed(&retry, &namespace, &key)).await;
        assert!(
            matches!(refused, Err(Error::OperationCompleted(_))),
            "{refused:?}"
        );
        assert!(!exists(&pool, &retry).await);

        let fenced = Uuid::now_v7().to_string();
        let refused = write(
            &pool,
            &chain,
            &fenced,
            audit(&fenced).fenced_by(stale_fence()),
        )
        .await;
        assert!(refused.is_err(), "a stale fence committed");
        assert!(!exists(&pool, &fenced).await);

        let log = PostgresAuditLog::new(pool.clone());
        assert_eq!(log.query(&chain, None, None).await.unwrap().len(), 1);
        assert!(log.verify_chain(&chain).await.unwrap().valid);
    }

    // Regression: a sign-in that expires while its mutation waits for the
    // session row's lock fences the mutation. Its transaction began while
    // the sign-in was live, so the expiry is compared with the clock once
    // the lock is held, not with the transaction's start.
    #[tokio::test]
    async fn a_sign_in_expiring_during_a_lock_wait_fences_the_mutation() {
        let backend = backend().await;
        let pool = pool().await;
        let profile = Profile::new(Some(&format!("fenced-{}", Uuid::now_v7().simple())));
        backend
            .create_profile(&profile, audit("profile"))
            .await
            .unwrap();
        let session = Session::new(
            profile.id,
            None,
            jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2),
        );
        backend
            .create_session(&session, audit("session"))
            .await
            .unwrap();

        // Another transaction holds the session row.
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM sessions WHERE id = $1 FOR UPDATE")
            .bind(session.id)
            .execute(&mut *holder)
            .await
            .unwrap();
        let (chain, id) = (chain(), Uuid::now_v7().to_string());
        let fence = ActorFence::Session {
            session: session.id,
            profile: profile.id,
            fresh_until: None,
            assignment: None,
        };
        let writer = {
            let (pool, chain, id) = (pool.clone(), chain.clone(), id.clone());
            tokio::spawn(
                async move { write(&pool, &chain, &id, audit(&id).fenced_by(fence)).await },
            )
        };
        // The writer begins while the sign-in is live and waits for the
        // lock until after it expires.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        holder.commit().await.unwrap();

        let refused = writer.await.unwrap();
        assert!(matches!(refused, Err(Error::Fenced(_))), "{refused:?}");
        assert!(!exists(&pool, &id).await);
    }

    impl HostRelease for PostgresBackend {
        fn storage(&self) -> &dyn StorageBackend {
            self
        }

        async fn release(
            &self,
            release: Release,
            profile: ProfileId,
            end: &SessionEnd,
            mut ctx: MutationContext,
        ) -> Result<Vec<Session>, Error> {
            let mut tx = self.pool().begin().await.unwrap();
            let ended = match release {
                Release::Principal(id) => {
                    assert!(Self::unbind_principal_in_tx(&mut tx, id, profile).await?);
                    Vec::new()
                }
                Release::FederatedSessions => {
                    Self::end_federated_sessions_in_tx(&mut tx, profile, end, &mut ctx).await?
                }
                Release::Access => {
                    Self::revoke_access_in_tx(&mut tx, profile, end, "host", &mut ctx)
                        .await?
                        .sessions
                }
            };
            Self::audit_in_tx(&mut tx, &chain(), ctx).await?;
            tx.commit().await.unwrap();
            Ok(ended)
        }
    }

    #[tokio::test]
    async fn a_host_release_commits_or_leaves_everything_standing() {
        a_release_commits_with_the_host_and_ends_what_it_names(&backend().await).await;
    }

    #[tokio::test]
    async fn a_former_holders_late_confirmation_commits_nothing() {
        a_late_confirmation_of_a_former_holder_commits_nothing(&backend().await).await;
    }

    // Writers of one chain at once, on separate connections: each record
    // follows the one before it and the chain verifies, never forked from
    // one head.
    #[tokio::test]
    async fn concurrent_host_writers_extend_one_chain() {
        let pool = pool().await;
        let chain = chain();
        let ids: Vec<String> = (0..8).map(|_| Uuid::now_v7().to_string()).collect();
        let writes = ids.iter().map(|id| write(&pool, &chain, id, audit(id)));
        for result in futures::future::join_all(writes).await {
            result.unwrap();
        }
        let log = PostgresAuditLog::new(pool.clone());
        let records = log.query(&chain, None, None).await.unwrap();
        assert_eq!(records.len(), ids.len());
        let sequences: Vec<u64> = records.iter().map(|r| r.sequence).collect();
        assert_eq!(sequences, (1..=ids.len() as u64).collect::<Vec<_>>());
        assert!(log.verify_chain(&chain).await.unwrap().valid);
    }
}

#[cfg(feature = "storage-sqlite")]
mod sqlite {
    use super::*;
    use sid_storage::sqlite::{SqliteAuditLog, SqliteBackend};
    use sqlx::SqlitePool;

    impl HostRelease for SqliteBackend {
        fn storage(&self) -> &dyn StorageBackend {
            self
        }

        async fn release(
            &self,
            release: Release,
            profile: ProfileId,
            end: &SessionEnd,
            mut ctx: MutationContext,
        ) -> Result<Vec<Session>, Error> {
            let mut tx = Self::begin_write_on(self.pool()).await?;
            let ended = match release {
                Release::Principal(id) => {
                    assert!(Self::unbind_principal_in_tx(&mut tx, id, profile).await?);
                    Vec::new()
                }
                Release::FederatedSessions => {
                    Self::end_federated_sessions_in_tx(&mut tx, profile, end, &mut ctx).await?
                }
                Release::Access => {
                    Self::revoke_access_in_tx(&mut tx, profile, end, "host", &mut ctx)
                        .await?
                        .sessions
                }
            };
            Self::commit_mutation(tx, &chain(), ctx).await?;
            Ok(ended)
        }
    }

    #[tokio::test]
    async fn a_host_release_commits_or_leaves_everything_standing() {
        let backend = SqliteBackend::new_in_memory().await.unwrap();
        a_release_commits_with_the_host_and_ends_what_it_names(&backend).await;
    }

    #[tokio::test]
    async fn a_former_holders_late_confirmation_commits_nothing() {
        let backend = SqliteBackend::new_in_memory().await.unwrap();
        a_late_confirmation_of_a_former_holder_commits_nothing(&backend).await;
    }

    async fn pool() -> SqlitePool {
        let backend = SqliteBackend::new_in_memory().await.unwrap();
        let pool = backend.pool().clone();
        sqlx::query(CREATE_HOST_TABLE).execute(&pool).await.unwrap();
        pool
    }

    async fn write(
        pool: &SqlitePool,
        chain: &str,
        id: &str,
        ctx: MutationContext,
    ) -> Result<(), Error> {
        let mut tx = SqliteBackend::begin_write_on(pool).await?;
        sqlx::query("INSERT INTO host_mutation_items (id) VALUES (?)")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        SqliteBackend::commit_mutation(tx, chain, ctx).await
    }

    async fn exists(pool: &SqlitePool, id: &str) -> bool {
        sqlx::query("SELECT 1 FROM host_mutation_items WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_some()
    }

    // The host row commits with its audit record, which reads back and
    // verifies in its chain.
    #[tokio::test]
    async fn a_host_mutation_commits_with_its_audit() {
        let pool = pool().await;
        let (chain, id) = (chain(), Uuid::now_v7().to_string());
        write(&pool, &chain, &id, audit(&id)).await.unwrap();
        assert!(exists(&pool, &id).await);
        let log = SqliteAuditLog::new(pool.clone());
        let records = log.query(&chain, None, None).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].action, "host.item_created");
        assert!(log.verify_chain(&chain).await.unwrap().valid);
    }

    // Regression guard: a retry under a completed operation key and a write
    // whose fence no longer holds commit neither the host row nor an audit
    // record.
    #[tokio::test]
    async fn a_refused_finalization_rolls_the_host_row_back() {
        let pool = pool().await;
        let (chain, namespace) = (chain(), format!("host:{}", Uuid::now_v7()));
        let key = OperationKey::parse(&Uuid::new_v4().to_string()).unwrap();
        let first = Uuid::now_v7().to_string();
        write(&pool, &chain, &first, keyed(&first, &namespace, &key))
            .await
            .unwrap();
        let retry = Uuid::now_v7().to_string();
        let refused = write(&pool, &chain, &retry, keyed(&retry, &namespace, &key)).await;
        assert!(
            matches!(refused, Err(Error::OperationCompleted(_))),
            "{refused:?}"
        );
        assert!(!exists(&pool, &retry).await);

        let fenced = Uuid::now_v7().to_string();
        let refused = write(
            &pool,
            &chain,
            &fenced,
            audit(&fenced).fenced_by(stale_fence()),
        )
        .await;
        assert!(refused.is_err(), "a stale fence committed");
        assert!(!exists(&pool, &fenced).await);

        let log = SqliteAuditLog::new(pool.clone());
        assert_eq!(log.query(&chain, None, None).await.unwrap().len(), 1);
        assert!(log.verify_chain(&chain).await.unwrap().valid);
    }
}
