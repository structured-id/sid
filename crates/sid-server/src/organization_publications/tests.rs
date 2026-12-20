use jiff::Timestamp;
use sid_core::models::{
    AuditEntry, ClientCredential, ConnectionOwner, EntryConnection, EntryHandle, IssuerId, OrgId,
};
use sid_keys::EncryptedField;

use super::*;

/// A connection to `issuer` bringing identities of `source`.
fn connection(issuer: &str, source: Option<OrgId>) -> EntryConnection {
    let now = Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap();
    EntryConnection {
        handle: EntryHandle::generate(),
        owner: ConnectionOwner::Administration,
        name: "Source".into(),
        issuer: issuer.into(),
        source,
        recipient_issuer: IssuerId::generate(),
        callback: "https://sid.example.com/auth/federation/callback".into(),
        use_return: None,
        client_id: "client".into(),
        client_registration: sid_core::models::ClientRegistration::Ordinary,
        credential: ClientCredential::SecretBasic(EncryptedField {
            ciphertext: vec![1; 48],
            nonce: [1; 12],
            key_version: 1,
            context: "entry-connection:test".into(),
        }),
        enabled: true,
        revision: 0,
        created_at: now,
        updated_at: now,
    }
}

/// An organization is located only through a connection registered for
/// exactly it: none is no location, and the platform's connection, which
/// brings several organizations' identities, locates none of them. A
/// located organization's publication is read at its installation's
/// origin, and a failure to read it is an error, never "no list". Bug
/// prevented: an organization's list read from the platform or from another
/// organization's installation.
#[tokio::test]
async fn an_organization_is_read_only_where_it_is_connected() {
    let store = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let audit = || AuditEntry::system("test", "entry_connection").into();
    let source = OrgId::generate();
    store
        .create_entry_connection(
            &connection(
                "https://sid.example.com/i/0123456789abcdef0123456789abcdef",
                None,
            ),
            audit(),
        )
        .await
        .unwrap();
    let publications = ConnectedPublications::new(store.clone());
    let issuer = [0x30, 0x00];
    assert_eq!(
        publications
            .issuer_status(source.into_uuid(), &issuer)
            .await,
        Ok(None)
    );

    // Registered for the organization at an origin that does not answer.
    store
        .create_entry_connection(
            &connection("https://127.0.0.1:1/i/0123456789abcdef", Some(source)),
            audit(),
        )
        .await
        .unwrap();
    assert!(
        publications
            .issuer_status(source.into_uuid(), &issuer)
            .await
            .is_err()
    );
    assert_eq!(
        publications.issuer_status(Uuid::now_v7(), &issuer).await,
        Ok(None)
    );
}

/// A set of one generation holding `certificate`.
fn listing(certificate: &[u8]) -> sid_plugin::platform_ca::PlatformCaSet {
    sid_plugin::platform_ca::PlatformCaSet {
        revision: 1,
        generations: vec![sid_plugin::platform_ca::PlatformCa {
            generation: 1,
            certificate: certificate.to_vec(),
            state: sid_plugin::platform_ca::PlatformCaState::Active,
            overlap_end: None,
        }],
        issued_at: 0,
        next_update: 3600,
    }
}

/// The organization's candidates are read in turn until one lists the
/// passport's exact issuer, and that one alone gives the list: a valid
/// publication without the certificate is passed over, never hides the next
/// that has it, and never lends its list; a candidate that could not be
/// built or read is a failure and the next is still read. Only when none
/// lists it is the last failure reported; candidates that all answered
/// without it are no answer. Bug prevented: the first valid publication of
/// an organization, without the needed certificate, hiding a second that has
/// it, or one publication's list taken for another's certificate.
#[tokio::test]
async fn only_the_publication_listing_the_issuer_answers() {
    let issuer = vec![0x30, 0x01];
    // 1: no publication; 2: unreadable; 3: valid, without the issuer;
    // 4: lists the issuer; 5: never asked.
    let candidates = vec![
        Err("no publication".to_owned()),
        Ok(2u32),
        Ok(3),
        Ok(4),
        Ok(5),
    ];
    fn fetch(n: &u32) -> Read<'_, sid_plugin::platform_ca::PlatformCaSet> {
        let n = *n;
        Box::pin(async move {
            match n {
                2 => Err("unreadable".to_owned()),
                3 => Ok(listing(&[0x30, 0x02])),
                4 => Ok(listing(&[0x30, 0x01])),
                _ => panic!("candidate {n} is not read"),
            }
        })
    }
    fn crl(n: &u32, generation: u32) -> Read<'_, Vec<u8>> {
        let n = *n;
        Box::pin(async move {
            assert_eq!(
                n, 4,
                "the list comes from the publication listing the issuer"
            );
            assert_eq!(generation, 1);
            Ok(vec![4])
        })
    }
    assert_eq!(
        first_listing(candidates, &issuer, fetch, crl).await,
        Ok(Some(PublishedIssuer {
            publication: listing(&issuer),
            crl: vec![4],
        }))
    );

    let none_lists = vec![Ok(3u32)];
    assert_eq!(
        first_listing(none_lists, &issuer, fetch, crl).await,
        Ok(None)
    );
    let failing = vec![Ok(3u32), Ok(2)];
    assert_eq!(
        first_listing(failing, &issuer, fetch, crl).await,
        Err("unreadable".to_owned())
    );
}

/// A connection whose issuer names no publication (a loopback HTTP issuer
/// of development) is one failed candidate, not the end of the lookup: the
/// organization's other connections are still tried, enabled ones first.
/// Bug prevented: one such connection, even a disabled one, keeping every
/// healthy publication of the organization from being read.
#[tokio::test]
async fn a_connection_without_a_publication_does_not_hide_the_others() {
    // A publication's HTTPS client needs the process's TLS provider, as the
    // server installs it at start.
    crate::test_tls::install_provider();
    let store = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .unwrap(),
    );
    let audit = || AuditEntry::system("test", "entry_connection").into();
    let source = OrgId::generate();
    let mut development = connection("http://127.0.0.1:8080/i/0123456789abcdef", Some(source));
    development.enabled = false;
    store
        .create_entry_connection(&development, audit())
        .await
        .unwrap();
    store
        .create_entry_connection(
            &connection(
                "https://source.sid.example.com/i/0123456789abcdef",
                Some(source),
            ),
            audit(),
        )
        .await
        .unwrap();
    let candidates = ConnectedPublications::new(store)
        .publications(source.into_uuid())
        .await
        .expect("the organization's connections are read");
    assert_eq!(candidates.len(), 2);
    assert!(
        candidates[0].is_ok(),
        "the enabled HTTPS one first: {:?}",
        candidates[0].as_ref().err()
    );
    assert!(candidates[1].is_err(), "the HTTP one names no publication");
}
