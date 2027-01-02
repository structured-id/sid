// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_plugin::CredentialStore;

/// The bundled bus serves the single-binary installation, which runs no
/// separate receiver: unset owes facts to nobody there, rather than to an
/// absent service whose work would pile up. On an external bus the receivers
/// are part of the deployment: unset stops startup instead of guessing. A
/// list names each receiver, `none` names none, and a name that is not an
/// address token stops startup instead of being dropped.
#[test]
fn required_receivers_from_setting() {
    use crate::embedded_nats::EventBusMode;
    let external = EventBusMode::External("nats://nats.sid.example.com:4222".into());
    let names = |mode: &EventBusMode, setting| {
        required_receivers(mode, setting)
            .unwrap()
            .into_iter()
            .map(|r| {
                assert!(r.event_types.is_empty(), "a receiver is owed every fact");
                r.recipient.to_string()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&EventBusMode::Embedded, None), Vec::<String>::new());
    assert_eq!(
        names(&EventBusMode::Embedded, Some(" ")),
        Vec::<String>::new()
    );
    assert!(
        required_receivers(&external, None).is_err(),
        "external unset"
    );
    assert!(
        required_receivers(&external, Some("")).is_err(),
        "external empty"
    );
    assert_eq!(names(&external, Some("none")), Vec::<String>::new());
    assert_eq!(
        names(&external, Some("sid-notify, audit-sink")),
        ["sid-notify", "audit-sink"]
    );
    assert_eq!(
        names(&EventBusMode::Embedded, Some("sid-notify")),
        ["sid-notify"]
    );
    for invalid in ["sid.notify", "a,,b", "sid-notify,*"] {
        assert!(
            required_receivers(&external, Some(invalid)).is_err(),
            "{invalid}"
        );
    }
}

/// The in-process bus keeps no addressed work, so a receiver named for it
/// would be owed facts nothing can ever hand over: naming one stops startup.
/// Unset and `none` name none, as on the bundled bus.
#[test]
fn in_process_bus_takes_no_required_receivers() {
    use crate::embedded_nats::EventBusMode;
    let mode = EventBusMode::InProcess;
    for none in [None, Some(""), Some(" "), Some("none")] {
        assert!(
            required_receivers(&mode, none).unwrap().is_empty(),
            "{none:?}"
        );
    }
    for named in ["sid-notify", " scim-outbound ", "sid-notify, audit-sink"] {
        let refused = required_receivers(&mode, Some(named))
            .expect_err("a receiver needs a durable bus")
            .to_string();
        assert!(refused.contains("in-process"), "{named}: {refused}");
    }
}

/// A separate history evaluator reports its cleanup settlements on the bus
/// as addressed work; the in-process bus cannot carry them, so that pairing
/// stops startup instead of retrying the consumer forever. The in-process
/// evaluator needs no bus, and both NATS modes carry the settlements.
#[test]
fn a_separate_history_evaluator_needs_a_durable_bus() {
    use crate::embedded_nats::EventBusMode;
    let external = EventBusMode::External("nats://nats.sid.example.com:4222".into());
    assert!(bus_carries_history_evaluator(&EventBusMode::InProcess, false).is_ok());
    let refused = bus_carries_history_evaluator(&EventBusMode::InProcess, true)
        .expect_err("settlements need a durable bus")
        .to_string();
    assert!(
        refused.contains("SID_PASSWORD_HISTORY_EVALUATOR"),
        "{refused}"
    );
    for mode in [EventBusMode::Embedded, external] {
        assert!(bus_carries_history_evaluator(&mode, true).is_ok());
        assert!(bus_carries_history_evaluator(&mode, false).is_ok());
    }
}

/// A generated key goes to a new file only: an existing key is never
/// overwritten, and a private key is readable by its owner alone.
#[test]
fn a_generated_key_file_is_new_and_private_keys_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("jwt_private.pem");
    let public = dir.path().join("jwt_public.pem");
    write_new_key_file(private.to_str().unwrap(), b"private", true).unwrap();
    write_new_key_file(public.to_str().unwrap(), b"public", false).unwrap();
    assert_eq!(std::fs::read(&private).unwrap(), b"private");
    assert!(
        write_new_key_file(private.to_str().unwrap(), b"other", true).is_err(),
        "an existing key is kept"
    );
    assert_eq!(std::fs::read(&private).unwrap(), b"private");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&private), 0o600);
        assert_ne!(mode(&public) & 0o044, 0, "the public key stays readable");
    }
}

/// Generation creates the directories its key files go to, and nothing else:
/// a server whose keys are mounted elsewhere never needs a writable default
/// data directory.
#[test]
fn generated_keys_get_their_own_directories() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("keys/private/jwt_private.pem");
    let public = dir.path().join("keys/public/jwt_public.pem");
    assert!(ensure_jwt_key_pair(private.to_str().unwrap(), public.to_str().unwrap()).unwrap());
    assert!(private.exists() && public.exists());
}

/// The first start makes a matching pair, a later start keeps the pair it
/// finds, and a half pair (one file without the other, e.g. after a partial
/// restore) stops startup without writing anything: generating the missing
/// half would pair it with an unrelated key, and tokens the server signs
/// would not verify against the public key it advertises.
#[test]
fn the_jwt_key_pair_is_made_whole_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("jwt_private.pem");
    let public = dir.path().join("jwt_public.pem");
    let (private_path, public_path) = (private.to_str().unwrap(), public.to_str().unwrap());

    assert!(ensure_jwt_key_pair(private_path, public_path).unwrap());
    let (made_private, made_public) = (
        std::fs::read(&private).unwrap(),
        std::fs::read(&public).unwrap(),
    );
    sid_authn::jwt::JwtService::new(
        &made_private,
        &made_public,
        "https://sid.example.com".into(),
    )
    .expect("the pair matches");
    assert!(!ensure_jwt_key_pair(private_path, public_path).unwrap());
    assert_eq!(
        std::fs::read(&private).unwrap(),
        made_private,
        "kept as found"
    );

    std::fs::remove_file(&private).unwrap();
    let refused = ensure_jwt_key_pair(private_path, public_path)
        .expect_err("half a pair")
        .to_string();
    assert!(
        refused.contains(private_path) && refused.contains(public_path),
        "{refused}"
    );
    assert!(!private.exists(), "nothing written");
    assert_eq!(std::fs::read(&public).unwrap(), made_public);

    std::fs::remove_file(&public).unwrap();
    std::fs::write(&private, &made_private).unwrap();
    assert!(ensure_jwt_key_pair(private_path, public_path).is_err());
    assert!(!public.exists(), "nothing written");
}

/// An installation that ever addressed work to a receiver is refused the
/// in-process bus, whether that delivery is still open or recorded done (a
/// done delivery may still wait in the durable bus that accepted it); one
/// that never did is accepted, whatever other work it holds.
#[tokio::test]
async fn an_installation_that_addressed_work_keeps_its_durable_bus() {
    use sid_core::models::event::{Event, WorkRecipient, event_types};
    use sid_plugin::WorkStore;
    let store = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    store
        .enqueue_work(&sid_core::models::NewWork::new(
            sid_core::models::WorkKind::new("backchannel.logout").unwrap(),
            b"{}".to_vec(),
        ))
        .await
        .unwrap();
    refuse_addressed_history(&store)
        .await
        .expect("no work was ever addressed to a receiver");

    let delivery = Event::new("test", event_types::SESSION_REVOKED)
        .deliver(&WorkRecipient::new("sid-notify").unwrap());
    store.enqueue_work(&delivery).await.unwrap();
    let claimed = store
        .claim_work(
            &[
                sid_core::models::WorkKind::new(sid_core::models::event::EVENT_DELIVERY_KIND)
                    .unwrap(),
            ],
            "w",
            1,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(
        store
            .complete_work(claimed[0].id, claimed[0].generation, None)
            .await
            .unwrap()
    );
    let refused = refuse_addressed_history(&store)
        .await
        .expect_err("a done delivery may still wait in the old bus")
        .to_string();
    assert!(refused.contains("durable bus"), "{refused}");
}

/// A fact owed to a receiver is one item with the history publication, so
/// what shows that facts were addressed is the store's mark: without it the
/// switch would strand facts still waiting in the durable bus.
#[tokio::test]
async fn an_installation_that_owed_facts_keeps_its_durable_bus() {
    use sid_core::models::event::{Event, addressed_events_mark, event_types};
    use sid_plugin::WorkStore;
    let store = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    store
        .enqueue_work(&Event::new("test", event_types::SESSION_REVOKED).relay())
        .await
        .unwrap();
    refuse_addressed_history(&store)
        .await
        .expect("a fact owed to the history alone addresses nobody");
    store.enqueue_work(&addressed_events_mark()).await.unwrap();
    let refused = refuse_addressed_history(&store)
        .await
        .expect_err("facts were addressed to receivers")
        .to_string();
    assert!(refused.contains("durable bus"), "{refused}");
}

/// Every server over one SQLite file holds its bus lock: shared on a durable
/// bus, so several may run together, exclusive with the in-process bus, so it
/// runs beside no other process whatever bus that one uses (a rolling switch
/// included). A lock frees when its holder ends.
#[test]
fn the_in_process_bus_holds_its_database_alone() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("auth.db");
    let durable = hold_database(&database, false).expect("a durable server");
    let second_durable = hold_database(&database, false).expect("durable servers share");
    let refused = hold_database(&database, true)
        .expect_err("in-process beside durable servers")
        .to_string();
    assert!(refused.contains("another process"), "{refused}");
    drop((durable, second_durable));

    let in_process = hold_database(&database, true).expect("free once they ended");
    assert!(
        hold_database(&database, true).is_err(),
        "a second in-process server"
    );
    let refused = hold_database(&database, false)
        .expect_err("a durable server beside the in-process one")
        .to_string();
    assert!(refused.contains("in-process bus"), "{refused}");
    drop(in_process);
    hold_database(&database, false).expect("free again");
}

/// A `sqlite:` URL and a plain path to one file lock the same file, as the
/// database the backend opens is the same.
#[tokio::test]
async fn every_name_of_one_sqlite_file_locks_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("auth.db");
    sid_storage::sqlite::SqliteBackend::new(plain.to_str().unwrap())
        .await
        .unwrap();
    let url = format!("sqlite://{}", plain.display());
    let (by_path, by_url) = (
        sid_storage::sqlite::SqliteBackend::database_file(plain.to_str().unwrap()).unwrap(),
        sid_storage::sqlite::SqliteBackend::database_file(&url).unwrap(),
    );
    assert_eq!(by_path, by_url);
    let _held = hold_database(&by_path, true).unwrap();
    assert!(hold_database(&by_url, true).is_err());
}

/// The SQLite file is named by `SID_STORAGE_SQLITE_PATH`. The old name
/// `SID_SQLITE_PATH` is refused rather than ignored: ignoring it would open
/// the default file and start a deployment that set it as a new one.
#[test]
fn sqlite_path_refuses_the_old_setting_name() {
    assert!(refuse_renamed_setting(None).is_ok());
    let refused = refuse_renamed_setting(Some("/data/old.db"))
        .expect_err("the old name is not read")
        .to_string();
    assert!(refused.contains("SID_STORAGE_SQLITE_PATH"), "{refused}");
}

/// Explicit malformed security settings must stop startup, never disable
/// proof verification or silently select a different policy.
#[test]
fn zkpp_settings_refuse_malformed_security_configuration() {
    use std::env::VarError::NotPresent;
    for value in ["TRUE", "", "tru", "yes"] {
        assert!(zkpp_settings(Ok(value.into()), Err(NotPresent), Err(NotPresent)).is_err());
        assert!(zkpp_settings(Ok("true".into()), Ok(value.into()), Err(NotPresent)).is_err());
    }
    // 0 and 5 name no built-in policy; 1 to 4 do.
    for value in ["", "garbage", "0", "4294967296", "5"] {
        assert!(zkpp_settings(Ok("true".into()), Err(NotPresent), Ok(value.into())).is_err());
    }
    assert!(zkpp_settings(Ok("false".into()), Ok("false".into()), Err(NotPresent)).is_err());
    assert!(zkpp_settings(Ok("false".into()), Err(NotPresent), Err(NotPresent)).is_err());
    assert!(
        zkpp_settings(
            Ok("true".into()),
            Err(std::env::VarError::NotUnicode("bad".into())),
            Err(NotPresent)
        )
        .is_err()
    );
    assert!(
        zkpp_settings(
            Ok("true".into()),
            Err(NotPresent),
            Err(std::env::VarError::NotUnicode("bad".into()))
        )
        .is_err()
    );
    assert!(
        zkpp_settings(
            Err(std::env::VarError::NotUnicode("bad".into())),
            Err(NotPresent),
            Err(NotPresent)
        )
        .is_err()
    );
}

/// Proofs are required unless `SID_ZKPP_SKIP_PROOF` explicitly says true/1:
/// an unset flag, false/0 keep them required, and an empty or unknown value
/// stops startup, so no mistyped or blank setting weakens the default.
#[test]
fn zkpp_settings_require_proofs_unless_explicitly_skipped() {
    use std::env::VarError::NotPresent;
    let settings = zkpp_settings(Err(NotPresent), Err(NotPresent), Err(NotPresent)).unwrap();
    assert!(settings.enabled());
    assert!(settings.config().require_proof);
    assert_eq!(settings.config().policy_version, 1);
    for skip in ["true", "1"] {
        let settings = zkpp_settings(Err(NotPresent), Ok(skip.into()), Err(NotPresent)).unwrap();
        assert!(settings.enabled());
        assert!(!settings.config().require_proof);
    }
    for keep in ["false", "0"] {
        let settings = zkpp_settings(Err(NotPresent), Ok(keep.into()), Err(NotPresent)).unwrap();
        assert!(settings.config().require_proof);
    }
    for unclear in ["", " ", "yes", "TRUE", "off"] {
        assert!(
            zkpp_settings(Err(NotPresent), Ok(unclear.into()), Err(NotPresent)).is_err(),
            "{unclear:?} must stop startup"
        );
    }
}

/// Without verifiers no proof can be checked: that is accepted only with an
/// explicit skip, never by turning the verifiers off alone.
#[test]
fn disabled_verifiers_need_an_explicit_skip() {
    use std::env::VarError::NotPresent;
    assert!(zkpp_settings(Ok("false".into()), Err(NotPresent), Err(NotPresent)).is_err());
    assert!(zkpp_settings(Ok("false".into()), Ok("false".into()), Err(NotPresent)).is_err());
    let settings = zkpp_settings(Ok("false".into()), Ok("true".into()), Err(NotPresent)).unwrap();
    assert!(!settings.enabled() && !settings.config().require_proof);
}

/// The history-epoch cutoff is absent unless set; a set value is a past RFC
/// 3339 instant. Malformed, non-Unicode or future values stop startup rather
/// than silently disabling or perpetually repeating epoch replacement.
#[test]
fn history_epoch_cutoff_accepts_only_a_past_instant() {
    use std::env::VarError::{NotPresent, NotUnicode};
    assert_eq!(history_epoch_cutoff(Err(NotPresent)).unwrap(), None);
    let past = history_epoch_cutoff(Ok("2026-10-01T12:00:00Z".into()))
        .unwrap()
        .unwrap();
    assert_eq!(past.to_string(), "2026-10-01T12:00:00Z");
    let offset = history_epoch_cutoff(Ok("2026-10-01T15:00:00+03:00".into()))
        .unwrap()
        .unwrap();
    assert_eq!(offset, past, "an offset names the same instant");
    for refused in ["", "yesterday", "2026-10-01", "2026-10-01 12:00:00"] {
        assert!(
            history_epoch_cutoff(Ok(refused.into())).is_err(),
            "{refused:?}"
        );
    }
    let future = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24)).to_string();
    assert!(history_epoch_cutoff(Ok(future)).is_err());
    assert!(history_epoch_cutoff(Err(NotUnicode("bad".into()))).is_err());
}

/// Without an evaluator address the evaluator runs in this server over its
/// local store. With one, this server calls the separate evaluator's
/// internal listener and opens no evaluator store; a malformed address stops
/// the start. The history write cutoff setting is raised into this server's
/// own durable cutoff in both cases, and into the in-process evaluator's; an
/// earlier setting lowers neither.
#[tokio::test]
async fn the_history_evaluator_runs_here_unless_a_remote_one_is_named() {
    use sid_authn::password_operation::PasswordHistoryAuthority;
    use std::env::VarError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let storage = store().await;
    let opened = AtomicUsize::new(0);
    let local = || {
        opened.fetch_add(1, Ordering::SeqCst);
        let store: Arc<dyn sid_plugin::history_keys::HistoryKeyStore> =
            Arc::new(storage.history_keys());
        async move { Ok(store) }
    };
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("master.key");
    let complete = [(
        "SID_PASSWORD_HISTORY_EVALUATOR",
        "http://history.sid.example.com:50051".to_owned(),
    )];
    let authority = |missing: &str, extra: Option<(&str, &str)>| {
        let vars: Vec<(String, String)> = complete
            .iter()
            .filter(|(name, _)| *name != missing)
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .chain(extra.map(|(n, v)| (n.to_owned(), v.to_owned())))
            .collect();
        let master = &master;
        let storage = &storage;
        async move {
            password_history_authority(
                |name| {
                    vars.iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone())
                        .ok_or(VarError::NotPresent)
                },
                storage,
                local,
                master,
            )
            .await
        }
    };
    let at = |instant: &str| instant.parse::<jiff::Timestamp>().unwrap();
    // The credential cutoff in force: an earlier raise changes nothing and
    // reports it.
    let credential_cutoff = async || {
        storage
            .raise_history_write_cutoff(
                at("2000-01-01T00:00:00Z"),
                AuditEntry::system("test", "cutoff").into(),
            )
            .await
            .unwrap()
    };

    let here = password_history_authority(
        |name| match name {
            "SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE" => Ok("2026-10-01T12:00:00Z".into()),
            _ => Err(VarError::NotPresent),
        },
        &storage,
        local,
        &master,
    )
    .await
    .unwrap();
    let PasswordHistoryAuthority::InProcess { store, .. } = here else {
        panic!("the evaluator runs here");
    };
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    // Its keys are sealed under versions its own store records, not the
    // credential service's field-key versions.
    assert_eq!(store.list_key_versions().await.unwrap().len(), 1);
    assert_eq!(credential_cutoff().await, at("2026-10-01T12:00:00Z"));
    assert_eq!(
        store.write_cutoff().await.unwrap(),
        Some(at("2026-10-01T12:00:00Z"))
    );

    assert!(matches!(
        authority("", None).await.unwrap(),
        PasswordHistoryAuthority::Remote(_)
    ));
    assert_eq!(
        opened.load(Ordering::SeqCst),
        1,
        "a client of a remote evaluator opens no evaluator store"
    );
    // A client of a remote evaluator fences its own commits: a later
    // cutoff is raised here too, and an earlier setting lowers nothing.
    assert!(
        authority(
            "",
            Some((
                "SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE",
                "2026-10-02T12:00:00Z"
            ))
        )
        .await
        .is_ok()
    );
    assert_eq!(credential_cutoff().await, at("2026-10-02T12:00:00Z"));
    assert!(
        authority(
            "",
            Some((
                "SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE",
                "2026-09-01T12:00:00Z"
            ))
        )
        .await
        .is_ok()
    );
    assert_eq!(
        credential_cutoff().await,
        at("2026-10-02T12:00:00Z"),
        "an earlier setting lowers nothing"
    );
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    // An evaluator address that is not a gRPC endpoint stops the start
    // instead of failing every preparation later.
    assert!(
        authority(
            "SID_PASSWORD_HISTORY_EVALUATOR",
            Some(("SID_PASSWORD_HISTORY_EVALUATOR", "not an address"))
        )
        .await
        .is_err(),
        "a malformed evaluator address was accepted"
    );

    // An evaluator address that is set but unreadable is not "unset": the
    // start fails rather than handing this server the history keys.
    let unreadable = password_history_authority(
        |name| match name {
            "SID_PASSWORD_HISTORY_EVALUATOR" => Err(VarError::NotUnicode("\u{fffd}".into())),
            _ => Err(VarError::NotPresent),
        },
        &storage,
        local,
        &master,
    )
    .await;
    assert!(unreadable.is_err());
}

/// A database restored from a snapshot taken before a cutoff carries no
/// cutoff of its own; the deployment's setting, kept outside the snapshot,
/// restores it at start before anything is served: a history commit under a
/// key created before it is refused again, in the credential store and the
/// evaluator's, while a replacement prepared under a later key applies.
#[tokio::test]
async fn a_restored_database_gets_the_configured_cutoff_back() {
    use sid_core::models::{
        Credential, CredentialData, CredentialType, HistoryCommit, HistoryEpochDescriptor,
        HistoryEpochId, HistoryEvidence, HistoryKsf, HistorySuite, Profile,
    };

    let storage = store().await;
    let ctx = || AuditEntry::system("test", "restore").into();
    let profile = Profile::new(Some("restored"));
    storage.create_profile(&profile, ctx()).await.unwrap();
    let password = Credential::new(profile.id, CredentialType::Opaque, b"p0".to_vec(), None);
    storage.create_credential(&password, ctx()).await.unwrap();
    let at = |instant: &str| instant.parse::<jiff::Timestamp>().unwrap();
    let epoch = |created_at| HistoryEpochDescriptor {
        id: HistoryEpochId::generate(),
        suite: HistorySuite::PallasPoseidonV1,
        public_key: [1; 32],
        ksf: HistoryKsf::DEFAULT,
        ksf_salt: [2; 32],
        created_at,
    };
    let withdrawn = epoch(at("2026-09-01T00:00:00Z"));
    let commit = |revision, epochs: Vec<HistoryEpochDescriptor>| HistoryCommit {
        owner: profile.id,
        expected_revision: revision,
        entries: vec![(epochs[0].id, [revision as u8; 32])],
        epochs,
        evidence: HistoryEvidence {
            operation: uuid::Uuid::now_v7(),
            policy_version: 1,
        },
        retention: 3,
        max_age_days: 0,
    };
    let next = |data: &[u8]| {
        let mut new = password.clone();
        new.data = CredentialData::new(data.to_vec());
        new
    };
    // The snapshot: history written before the cutoff, no cutoff recorded.
    assert!(
        storage
            .change_password(
                password.id,
                b"p0",
                &next(b"p1"),
                Some(&commit(0, vec![withdrawn])),
                ctx()
            )
            .await
            .unwrap()
    );

    let master_dir = tempfile::tempdir().unwrap();
    let authority = password_history_authority(
        |name| match name {
            "SID_PASSWORD_HISTORY_EPOCH_NOT_BEFORE" => Ok("2026-10-01T00:00:00Z".into()),
            _ => Err(std::env::VarError::NotPresent),
        },
        &storage,
        || {
            let store: Arc<dyn sid_plugin::history_keys::HistoryKeyStore> =
                Arc::new(storage.history_keys());
            async move { Ok(store) }
        },
        &master_dir.path().join("master.key"),
    )
    .await
    .unwrap();
    let sid_authn::password_operation::PasswordHistoryAuthority::InProcess { store, .. } =
        authority
    else {
        panic!("the evaluator runs here");
    };
    assert_eq!(
        store.write_cutoff().await.unwrap(),
        Some(at("2026-10-01T00:00:00Z"))
    );

    let err = storage
        .change_password(
            password.id,
            b"p1",
            &next(b"p2"),
            Some(&commit(1, vec![withdrawn])),
            ctx(),
        )
        .await
        .expect_err("a commit under the withdrawn key after the restore");
    assert!(matches!(err, sid_core::Error::Fenced(_)), "{err:?}");
    let current = epoch(at("2026-10-02T00:00:00Z"));
    assert!(
        storage
            .change_password(
                password.id,
                b"p1",
                &next(b"p2"),
                Some(&commit(1, vec![current, withdrawn])),
                ctx()
            )
            .await
            .unwrap()
    );
}

fn retention(pairs: &[(&str, &str)]) -> anyhow::Result<sid::AuditRetention> {
    audit_retention_from_lookup(|k| {
        Ok(pairs
            .iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| v.to_string()))
    })
}

/// Unset: a year, archived (records are kept until an archive holds them);
/// both settings are read.
#[test]
fn audit_retention_defaults_to_a_year_archived() {
    use sid::{AuditRetention, RetentionAction};
    assert_eq!(retention(&[]).unwrap(), AuditRetention::default());
    assert_eq!(
        retention(&[
            ("SID_AUDIT_RETENTION_DAYS", "30"),
            ("SID_AUDIT_RETENTION_ACTION", "delete")
        ])
        .unwrap(),
        AuditRetention {
            days: 30,
            action: RetentionAction::Delete
        }
    );
}

/// A value that does not parse, or is out of range, stops startup instead of
/// becoming the default (a bad setting once silently meant 365 days).
#[test]
fn audit_retention_refuses_bad_settings() {
    for days in ["", "abc", "0", "-5", "36501"] {
        assert!(
            retention(&[("SID_AUDIT_RETENTION_DAYS", days)]).is_err(),
            "{days:?}"
        );
    }
    assert!(retention(&[("SID_AUDIT_RETENTION_ACTION", "purge")]).is_err());
    // A setting the lookup cannot read is refused, not taken as unset.
    assert!(
        audit_retention_from_lookup(|k| {
            if k == "SID_AUDIT_RETENTION_DAYS" {
                anyhow::bail!("{k} is not valid Unicode")
            }
            Ok(None)
        })
        .is_err()
    );
}

/// The account integration is configured by its URL and its BFF's key file
/// together; neither means no account UI, anything partial or unreadable
/// stops the start instead of provisioning with invented settings.
#[test]
fn account_settings_need_the_url_and_the_keys() {
    let delivered = AccountClient::Delivered;
    let none = account_settings(None, None, None, delivered).unwrap();
    assert!(none.pages.is_none() && none.integration.is_none() && none.mailed.is_none());
    let empty = account_settings(Some(""), Some(""), Some(""), delivered).unwrap();
    assert!(empty.pages.is_none() && empty.integration.is_none());
    // A delivered account cabinet client that lost its keys is not quietly
    // reduced to pages: the start stops.
    assert!(
        account_settings(
            Some("https://account.sid.example.com"),
            None,
            None,
            delivered
        )
        .is_err()
    );
    assert!(account_settings(None, None, Some("/nonexistent/jwks.json"), delivered).is_err());
    assert!(
        account_settings(
            Some("https://account.sid.example.com"),
            None,
            Some("/nonexistent/jwks.json"),
            delivered
        )
        .is_err()
    );

    let dir = std::env::temp_dir().join(format!("sid-jwks-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let public = dir.join("public.json");
    std::fs::write(
        &public,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"bff"}]}"#,
    )
    .unwrap();
    let private = dir.join("private.json");
    std::fs::write(
        &private,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","kid":"bff"}]}"#,
    )
    .unwrap();
    let account = account_settings(
        Some("https://account.sid.example.com"),
        None,
        public.to_str(),
        delivered,
    )
    .unwrap();
    let settings = account.integration.unwrap();
    assert_eq!(
        settings.callback(),
        "https://account.sid.example.com/auth/callback"
    );
    assert_eq!(
        account.pages.unwrap().sign_in_page().as_str(),
        "https://account.sid.example.com/login"
    );
    // The cabinet beside the pages also opens the emailed links there.
    let Some(OwnPages::Placed(mailed)) = account.mailed else {
        panic!(
            "not where SID_ACCOUNT_URL places them: {:?}",
            account.mailed
        );
    };
    assert_eq!(
        mailed.password_reset_page().as_str(),
        "https://account.sid.example.com/reset/new"
    );
    // The BFF's private key never belongs in SID's configuration.
    assert!(
        account_settings(
            Some("https://account.sid.example.com"),
            None,
            private.to_str(),
            delivered
        )
        .is_err()
    );
    assert!(
        account_settings(
            Some("http://account.sid.example.com"),
            None,
            public.to_str(),
            delivered
        )
        .is_err()
    );
    // A cabinet served beside its pages has no URL of its own.
    assert!(
        account_settings(
            Some("https://account.sid.example.com"),
            Some("https://ops.sid.example.com/account/"),
            public.to_str(),
            delivered
        )
        .is_err()
    );

    // A composition serving its cabinet apart, by a closed host: the URL
    // alone names the shared ceremony pages, with no client integration and
    // no emailed links.
    let apart = AccountClient::Apart;
    let pages_only =
        account_settings(Some("https://sid.example.com/account/"), None, None, apart).unwrap();
    assert!(pages_only.integration.is_none() && pages_only.mailed.is_none());
    assert_eq!(
        pages_only.pages.unwrap().sign_in_page().as_str(),
        "https://sid.example.com/account/login"
    );
    // Its client, at the closed host's mount: the pages stay public and
    // still open no emailed link, so a public reset never changes an account
    // whose management is the closed host's.
    let closed = account_settings(
        Some("https://sid.example.com/account/"),
        Some("https://ops.sid.example.com/account/"),
        public.to_str(),
        apart,
    )
    .unwrap();
    assert_eq!(
        closed.integration.unwrap().callback(),
        "https://ops.sid.example.com/account/auth/callback"
    );
    assert_eq!(
        closed.pages.unwrap().sign_in_page().as_str(),
        "https://sid.example.com/account/login"
    );
    assert!(closed.mailed.is_none());
    // Keys without the client's URL, or the URL without keys, name no client
    // and are refused rather than provisioning one nobody serves.
    for (client_url, keys) in [
        (None, public.to_str()),
        (Some("https://ops.sid.example.com/account/"), None),
    ] {
        assert!(
            account_settings(
                Some("https://sid.example.com/account/"),
                client_url,
                keys,
                apart
            )
            .is_err()
        );
    }
    let unset = account_settings(None, None, None, apart).unwrap();
    assert!(unset.pages.is_none() && unset.integration.is_none());
    assert!(account_settings(Some("http://sid.example.com/account/"), None, None, apart).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Account pages this process serves itself sign in with the installation's
/// own key. Alone they are the account pages too, and open the emailed links.
/// Beside the shared sign-in pages a host names (a site reached through its
/// issuer path on a shared host), the cabinet is apart from them: its
/// endpoints under its own mount, the pages staying the host's and opening no
/// emailed link. Bug prevented: a hosted site's cabinet registered with its
/// callback at the shared origin's root, where the host never sends it, or
/// replacing the shared sign-in pages its sign-ins use.
#[test]
fn served_account_pages_alone_or_apart_from_the_hosts_pages() {
    let keys = || {
        sid_core::models::ClientKeySet::from_json(
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"own"}]}"#,
        )
        .unwrap()
    };
    let own = served_account_settings("https://sid.example.com/account/", keys(), None).unwrap();
    assert_eq!(
        own.integration.unwrap().callback(),
        "https://sid.example.com/auth/callback"
    );
    // Served by this process, so wherever its public URL is set to be.
    assert!(
        matches!(&own.mailed, Some(OwnPages::Installation { mount }) if mount == "/account/"),
        "{:?}",
        own.mailed
    );

    let shared = account_settings(
        Some("https://sid.example.com/account/"),
        None,
        None,
        AccountClient::Apart,
    )
    .unwrap();
    let site = served_account_settings(
        "https://sid.example.com/i/0123abcd/account/",
        keys(),
        Some(&shared),
    )
    .unwrap();
    let integration = site.integration.unwrap();
    assert_eq!(
        integration.callback(),
        "https://sid.example.com/i/0123abcd/account/auth/callback"
    );
    assert_eq!(
        integration.backchannel_logout(),
        "https://sid.example.com/i/0123abcd/account/auth/backchannel-logout"
    );
    assert_eq!(
        site.pages.unwrap().sign_in_page().as_str(),
        "https://sid.example.com/account/login"
    );
    assert!(site.mailed.is_none());
}

async fn store() -> sid_storage::sqlite::SqliteBackend {
    sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap()
}

/// An unset setting is none; one that is no text stops the start, naming it,
/// rather than reading as unset: an unset management setting would let a
/// self-managed claim open, an unset account URL would leave the issuer
/// without its sign-in page.
#[test]
fn setting_refuses_non_text() {
    const NAME: &str = "SID_ACCOUNT_URL";
    assert_eq!(
        setting(NAME, Err(std::env::VarError::NotPresent)).unwrap(),
        None
    );
    assert_eq!(
        setting(NAME, Ok("central".into())).unwrap().as_deref(),
        Some("central")
    );
    let error = setting(
        NAME,
        Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
            "x",
        ))),
    )
    .expect_err("a value that is no text was read as unset");
    assert!(error.to_string().contains(NAME), "{error}");
}

/// `central` and `self` name the management, unset keeps the recorded one,
/// and any other value stops the start.
#[test]
fn management_setting_names_central_or_self() {
    use sid::Management;
    assert_eq!(
        management_setting(Some("central")).unwrap(),
        Some(Management::Central)
    );
    assert_eq!(
        management_setting(Some("self")).unwrap(),
        Some(Management::SelfManaged)
    );
    assert_eq!(management_setting(None).unwrap(), None);
    for setting in ["Central", "", "managed"] {
        assert!(management_setting(Some(setting)).is_err(), "{setting:?}");
    }
}

/// An installation is set up as a site of an existing organization only when
/// told which way: `new` takes the organization and entries, `recover` the
/// site as well, and the certificate file is read when named and absent
/// until the manager obtained it. A setting the chosen way does not use, a
/// missing or malformed one, an unreadable file and any other value stop the
/// start. Bug prevented: a setup setting silently ignored, so the
/// installation provisions a new organization or takes whichever site its
/// certificate names.
#[tokio::test]
async fn site_setup_reads_the_settings_of_the_chosen_way_only() {
    use sid::site_setup::SetupSite;
    let participants: Arc<dyn sid_fed::recipient::PresentedIdentities> = Arc::new(
        classical_recipient(
            Arc::new(
                sid_storage::sqlite::SqliteBackend::new_in_memory()
                    .await
                    .unwrap(),
            ),
            &Peers::default(),
        )
        .unwrap(),
    );
    let organization = uuid::Uuid::now_v7().to_string();
    let site = uuid::Uuid::now_v7().to_string();
    let selected = SiteSetupSettings {
        mode: Some("recover"),
        organization: Some(&organization),
        site: Some(&site),
        mounts: Some("https://b.sid.example.com, https://b.sid.example.com/work"),
        certificate: None,
        admissions: None,
    };
    let setup = |settings| site_setup(settings, &participants);

    assert!(setup(SiteSetupSettings::default()).unwrap().is_none());
    let added = SiteSetupSettings {
        mode: Some("new"),
        site: None,
        ..selected
    };
    let new = setup(added).unwrap().unwrap();
    assert_eq!(new.organization.to_string(), organization);
    assert_eq!(new.site, SetupSite::New);
    assert_eq!(new.mounts.len(), 2);
    assert_eq!(new.certificate, None);
    let pending = setup(selected).unwrap().unwrap();
    assert_eq!(pending.certificate, None);
    assert_eq!(pending.organization.to_string(), organization);
    assert_eq!(
        pending.site,
        SetupSite::Registered {
            site: sid_core::models::SiteId::from_uuid(uuid::Uuid::parse_str(&site).unwrap())
                .unwrap(),
            admissions: None,
        }
    );
    assert_eq!(
        pending
            .mounts
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>(),
        [
            sid_fed::participant::Mount::parse("https://b.sid.example.com")
                .unwrap()
                .as_str(),
            sid_fed::participant::Mount::parse("https://b.sid.example.com/work")
                .unwrap()
                .as_str(),
        ]
    );

    let dir = std::env::temp_dir().join(format!("sid-site-recovery-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("participant.der");
    std::fs::write(&file, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    let path = file.to_str().unwrap();
    let given = setup(SiteSetupSettings {
        certificate: Some(path),
        ..selected
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        given.certificate.unwrap().certificate,
        [0x30, 0x03, 0x02, 0x01, 0x01]
    );
    // The platform's record: one entry with a statement, one with the
    // platform's confirmed absence of one.
    use prost::Message;
    use sid_proto::sid::v1::federation::{
        EntryAdmissionReference, SiteAdmissionReference, entry_admission_reference::Accepted,
    };
    let org_uuid = uuid::Uuid::parse_str(&organization).unwrap();
    let reference = |entries: Vec<EntryAdmissionReference>| SiteAdmissionReference {
        organization: Some(sid_proto::sid::v1::ids::OrgId {
            value: org_uuid.as_bytes().to_vec(),
        }),
        site: Some(sid_proto::sid::v1::ids::SiteId {
            value: uuid::Uuid::parse_str(&site).unwrap().as_bytes().to_vec(),
        }),
        entries,
    };
    let record = dir.join("admissions.bin");
    std::fs::write(
        &record,
        reference(vec![
            EntryAdmissionReference {
                mount: "https://b.sid.example.com/".into(),
                accepted: Some(Accepted::Statement(vec![1, 2, 3])),
            },
            EntryAdmissionReference {
                mount: "https://b.sid.example.com/work".into(),
                accepted: Some(Accepted::None(())),
            },
        ])
        .encode_to_vec(),
    )
    .unwrap();
    let SetupSite::Registered {
        admissions: Some(recorded),
        ..
    } = setup(SiteSetupSettings {
        admissions: record.to_str(),
        ..selected
    })
    .unwrap()
    .unwrap()
    .site
    else {
        panic!("the record is read");
    };
    assert_eq!(recorded.organization.into_uuid(), org_uuid);
    assert_eq!(recorded.site.to_string(), site);
    assert_eq!(
        recorded.entries,
        [
            sid::site_setup::RecordedEntry {
                mount: "https://b.sid.example.com/".into(),
                statement: Some(vec![1, 2, 3]),
            },
            sid::site_setup::RecordedEntry {
                mount: "https://b.sid.example.com/work".into(),
                statement: None,
            },
        ]
    );
    let silent = dir.join("silent.bin");
    std::fs::write(
        &silent,
        reference(vec![EntryAdmissionReference {
            mount: "https://b.sid.example.com/".into(),
            accepted: None,
        }])
        .encode_to_vec(),
    )
    .unwrap();
    let garbage = dir.join("garbage.bin");
    std::fs::write(&garbage, [0xff, 0xff, 0xff]).unwrap();

    let missing = dir.join("missing.der");
    for refused in [
        SiteSetupSettings {
            mounts: None,
            ..selected
        },
        SiteSetupSettings {
            mounts: Some("https://b.sid.example.com, b.sid.example.com"),
            ..selected
        },
        SiteSetupSettings {
            mounts: selected.mounts,
            ..Default::default()
        },
        SiteSetupSettings {
            site: Some(&site),
            ..added
        },
        SiteSetupSettings {
            admissions: record.to_str(),
            ..added
        },
        SiteSetupSettings {
            organization: None,
            ..added
        },
        SiteSetupSettings {
            mounts: None,
            ..added
        },
        SiteSetupSettings {
            admissions: record.to_str(),
            ..Default::default()
        },
        SiteSetupSettings {
            admissions: silent.to_str(),
            ..selected
        },
        SiteSetupSettings {
            admissions: garbage.to_str(),
            ..selected
        },
        SiteSetupSettings {
            admissions: missing.to_str(),
            ..selected
        },
        SiteSetupSettings {
            mode: None,
            ..selected
        },
        SiteSetupSettings {
            certificate: Some(path),
            ..Default::default()
        },
        SiteSetupSettings {
            mode: Some("true"),
            ..selected
        },
        SiteSetupSettings {
            organization: None,
            ..selected
        },
        SiteSetupSettings {
            site: None,
            ..selected
        },
        SiteSetupSettings {
            organization: Some("acme"),
            ..selected
        },
        SiteSetupSettings {
            site: Some("root"),
            ..selected
        },
        SiteSetupSettings {
            certificate: missing.to_str(),
            ..selected
        },
    ] {
        assert!(setup(refused).is_err(), "{refused:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Regression: a missing relying party was taken from the issuer, so an
/// installation started with no RP settings ran passkeys for whatever host
/// its issuer named. With neither setting there is no relying party; one
/// without the other stops the start, the missing one named, with no derived
/// value. A Compose file passes an unset variable as an empty value.
#[test]
fn the_relying_party_is_named_as_a_pair_or_not_at_all() {
    for unset in [None, Some("")] {
        let none = webauthn_relying_party(unset.map(Into::into), unset.map(Into::into)).unwrap();
        assert_eq!(none, None);
        for (id, origin, missing) in [
            (unset, Some("https://sid.example.com"), "SID_RP_ID is"),
            (Some("sid.example.com"), unset, "SID_RP_ORIGIN is"),
        ] {
            let err = webauthn_relying_party(id.map(Into::into), origin.map(Into::into))
                .expect_err("half a relying party stops the start");
            assert!(err.to_string().contains(missing), "{err}");
        }
    }
}

/// An IP address is no RP ID (WebAuthn Level 3 §4, RP ID: a valid domain
/// string), so naming one is a wrong configuration and never reads as
/// passkeys turned off.
#[test]
fn an_ip_address_is_no_relying_party() {
    for (id, origin) in [
        ("192.0.2.10", "https://192.0.2.10"),
        ("[2001:db8::1]", "https://[2001:db8::1]"),
        ("sid.example.com", "https://192.0.2.10"),
    ] {
        assert!(
            webauthn_relying_party(Some(id.into()), Some(origin.into())).is_err(),
            "{id} at {origin}"
        );
    }
}

/// The settings name the relying party exactly. An origin that is not a URL,
/// or a URL that is more than an origin (a path, query or fragment), is
/// invalid rather than trimmed to one.
#[test]
fn the_relying_party_follows_its_settings() {
    let (id, origin) = webauthn_relying_party(
        Some("example.com".into()),
        Some("https://login.example.com:8443".into()),
    )
    .unwrap()
    .expect("both settings name a relying party");
    assert_eq!(id, "example.com");
    assert_eq!(origin.as_str(), "https://login.example.com:8443/");
    // A local installation reached at http://localhost is a secure context
    // (WebAuthn Level 3 §5.1.4.1, W3C Secure Contexts §3.1).
    assert!(
        webauthn_relying_party(
            Some("localhost".into()),
            Some("http://localhost:8080".into())
        )
        .is_ok()
    );
    for invalid in [
        // Regression: plain HTTP on a real host was taken as the RP origin.
        "http://login.example.com",
        // Credentials in a URL are no part of its origin.
        "https://user:secret@login.example.com",
        "not a url",
        "https://login.example.com/base",
        "https://login.example.com/?x=1",
        "https://login.example.com/#x",
        "data:text/plain,x",
    ] {
        assert!(
            webauthn_relying_party(Some("example.com".into()), Some(invalid.into())).is_err(),
            "{invalid}"
        );
    }
    // Regression: a primary host outside the RP ID was accepted, so the
    // main route could not use the credentials.
    assert!(
        webauthn_relying_party(
            Some("example.com".into()),
            Some("https://login.example.org".into())
        )
        .is_err()
    );
}

/// An installation on a shared host takes its relying party only from what
/// its preparation stored: with none stored it does not open, and no
/// setting stands in for it.
#[tokio::test]
async fn a_stored_relying_party_is_required() {
    let storage = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    let err = stored_relying_party(&storage)
        .await
        .expect_err("no stored pair opened");
    assert!(err.to_string().contains("passkey sign-in"), "{err}");

    let pair =
        sid_core::models::PasskeySignIn::new("sid.example.com", "https://sid.example.com").unwrap();
    sid::web_settings::WebSettingsAdmin::new(
        Arc::new(storage.clone()),
        &Url::parse("https://sid.example.com").unwrap(),
    )
    .pin_passkey_sign_in(&pair, AuditEntry::system("test", "web").into())
    .await
    .unwrap();
    let (id, origin) = stored_relying_party(&storage).await.unwrap();
    assert_eq!(id, "sid.example.com");
    assert_eq!(origin.as_str(), "https://sid.example.com/");
}

/// The process-wide parts carry the public feeds the given settings enable
/// and only those: the installation-owned providers are never among them,
/// and none is built for `none`. A host builds them once and every
/// installation it composes shares them. Bug prevented: each composed
/// installation built and refreshed its own copies of the public feeds.
#[tokio::test]
async fn shared_parts_carry_the_enabled_public_feeds() {
    // The feeds' HTTP clients need the process's TLS provider, as a host
    // installs it at start.
    crate::test_tls::install_provider();
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let of = |providers: &str| {
        Settings::of(
            [("SID_IPINTEL_PROVIDERS".to_owned(), providers.to_owned())]
                .into_iter()
                .collect(),
        )
    };
    let shared = SharedParts::build(&of("firehol,allowlist,self_learned"), cache.clone())
        .await
        .unwrap();
    let names: Vec<_> = shared.ip_feeds.iter().map(|f| f.source_name()).collect();
    assert_eq!(names, ["firehol_level1"]);
    let none = SharedParts::build(&of("none"), cache).await.unwrap();
    assert!(none.ip_feeds.is_empty());
}

/// A location database the settings name but the server cannot read, an empty
/// name included, stops the start and names the setting; with none named nothing is located. Bug
/// prevented: the server warned and started with its country rules off.
#[tokio::test]
async fn an_unreadable_location_database_stops_the_start() {
    let build = |database: Option<&str>| {
        let mut values =
            std::collections::HashMap::from([("SID_IPINTEL_PROVIDERS".into(), "none".into())]);
        values.extend(database.map(|path| ("SID_GEOIP_MMDB_PATH".into(), path.into())));
        let settings = Settings::of(values);
        async move {
            SharedParts::build(
                &settings,
                Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            )
            .await
        }
    };
    // An empty value is set, not absent: it selects no default.
    for unreadable in ["/nonexistent/country.mmdb", ""] {
        let refused = build(Some(unreadable)).await.err().unwrap();
        assert!(
            format!("{refused:#}").contains("SID_GEOIP_MMDB_PATH"),
            "{refused:#}"
        );
    }
    assert_eq!(build(None).await.unwrap().geoip.provider_count(), 0);
}

/// The address intelligence providers an installation runs are those its
/// own settings enable, not the process environment's. Bug prevented: a
/// host composing installations selected each one's allowlist and learned
/// reputation from its own process, so an installation asking for its
/// allowlist ran without it and one asking for none ran the process's.
#[test]
fn ip_providers_follow_the_installation_settings() {
    let of = |value: Option<&str>| {
        let settings = Settings::of(
            value
                .map(|v| ("SID_IPINTEL_PROVIDERS".to_owned(), v.to_owned()))
                .into_iter()
                .collect(),
        );
        enabled_ip_providers(&settings).unwrap()
    };
    assert_eq!(
        of(Some("Allowlist, self_learned")),
        ["allowlist", "self_learned"]
    );
    assert_eq!(of(Some("none")), Vec::<String>::new());
    assert_eq!(of(Some("")), Vec::<String>::new());
    assert_eq!(
        of(None),
        ["tor", "cloud", "firehol", "self_learned", "allowlist"]
    );
}

/// The refusal `open_store` gives for `settings`; a store it opened is a
/// failure of the test.
async fn store_refusal(settings: &[(&str, &str)]) -> String {
    let settings = Settings::of(
        settings
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    );
    match open_store(&settings).await {
        Ok(_) => panic!("a store was opened"),
        Err(e) => format!("{e:#}"),
    }
}

/// The embedded build serves its SQLite file whether the store is left unset
/// or named `sqlite`, as the embedded image names it (`Dockerfile.embedded`).
/// Bug prevented: the embedded image refusing to start on its own setting.
#[cfg(all(feature = "embedded-dev", not(feature = "storage-pg")))]
#[tokio::test]
async fn the_embedded_build_opens_its_sqlite_file_when_named() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("auth.db");
    let path = file.to_str().expect("a UTF-8 path");
    for backend in [None, Some("sqlite")] {
        let mut settings = vec![("SID_STORAGE_SQLITE_PATH".to_owned(), path.to_owned())];
        if let Some(backend) = backend {
            settings.push(("SID_STORAGE_BACKEND".to_owned(), backend.to_owned()));
        }
        let opened = open_store(&Settings::of(settings.into_iter().collect())).await;
        assert!(opened.is_ok(), "{backend:?}: {:?}", opened.err());
    }
}

/// A store name the server does not open stops the start, naming it, rather
/// than falling back to PostgreSQL. Bug prevented: a misspelt
/// `SID_STORAGE_BACKEND` served the installation from another store.
#[tokio::test]
async fn an_unknown_store_is_refused() {
    let refused = store_refusal(&[("SID_STORAGE_BACKEND", "coordinod")]).await;
    assert!(refused.contains("\"coordinod\""), "{refused}");
}

/// A CoordiNode store needs its server's address: none is assumed.
#[cfg(feature = "storage-coordinode")]
#[tokio::test]
async fn a_coordinode_store_needs_its_endpoint() {
    let refused = store_refusal(&[
        ("SID_STORAGE_BACKEND", "coordinode"),
        ("SID_STORAGE_COORDINODE_NAMESPACE", "sid"),
    ])
    .await;
    assert!(
        refused.contains("SID_STORAGE_COORDINODE_ENDPOINT"),
        "{refused}"
    );
}

/// A CoordiNode store needs its namespace, empty counting as none: a
/// default would serve another installation's records or an empty store.
/// Refused before any connection is attempted.
#[cfg(feature = "storage-coordinode")]
#[tokio::test]
async fn a_coordinode_store_needs_its_namespace() {
    for namespace in [None, Some("")] {
        let mut settings = vec![
            ("SID_STORAGE_BACKEND", "coordinode"),
            ("SID_STORAGE_COORDINODE_ENDPOINT", "http://127.0.0.1:1"),
        ];
        if let Some(namespace) = namespace {
            settings.push(("SID_STORAGE_COORDINODE_NAMESPACE", namespace));
        }
        let refused = store_refusal(&settings).await;
        assert!(
            refused.contains("SID_STORAGE_COORDINODE_NAMESPACE"),
            "{refused}"
        );
    }
}
