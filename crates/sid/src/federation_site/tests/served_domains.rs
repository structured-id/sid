// SPDX-License-Identifier: AGPL-3.0-only
//! Which certified entry serves a domain another installation asks about.

use sid_core::models::{OperationContext, WebSettings};
use sid_proto::sid::v1::admin as wire;

use super::*;
use crate::web_settings::{WebSettingsAdmin, WebSettingsError};

const ENTRY_HOST: &str = "b.sid.example.com";

/// A new keyed command, within the store's current period.
async fn command(storage: &dyn StorageBackend) -> OperationContext {
    let key = Uuid::now_v7().to_string();
    crate::test_support::operation(storage, &key).await
}

/// The administrator's change binding `domains`.
async fn bind(i: &Installed, domains: &[(&str, &str)]) -> Result<(), WebSettingsError> {
    let web = WebSettingsAdmin::new(i.storage.clone(), &url::Url::parse(ISSUER).unwrap());
    let request = wire::UpdateInstallationAddressesRequest {
        public_url: None,
        console_url: None,
        served_domains: Some(wire::ServedDomains {
            domains: domains
                .iter()
                .map(|(domain, mount)| wire::ServedDomain {
                    domain: (*domain).into(),
                    mount: (*mount).into(),
                })
                .collect(),
        }),
    };
    web.update_addresses(
        &i.admin,
        command(i.storage.as_ref()).await,
        &i.site,
        request,
    )
    .await
    .map(|_| ())
}

async fn bound(i: &Installed) -> Vec<(String, String)> {
    i.storage
        .web_settings()
        .await
        .unwrap()
        .unwrap_or_default()
        .served_domains
        .into_iter()
        .map(|served| (served.domain, served.mount))
        .collect()
}

async fn not_served(i: &Installed, domain: &str) {
    let answer = i.site.entry_serving(domain).await;
    assert!(
        matches!(&answer, Err(FederationSiteError::NotServed(d)) if d == domain),
        "{domain}: {answer:?}"
    );
}

// An installation entered at `b.sid.example.com` answers for that host by
// itself, and for `example.com` once an administrator binds it: the answer is
// the same exact entry with the certificate that lists it. Nothing is
// answered before a certificate is held, and neither a parent, a child nor an
// unbound domain is answered for. Bug prevented: an organization whose people
// are named under another domain than the one they sign in at cannot be
// reached, or an installation answering for a domain nobody gave it.
#[tokio::test]
async fn a_domain_is_served_at_the_entry_it_is_bound_to() {
    let i = installed().await;
    bind(&i, &[("example.com", &i.mount)]).await.unwrap();
    not_served(&i, ENTRY_HOST).await;
    not_served(&i, "example.com").await;

    i.enrolled().await;
    let held = i.storage.site_enrollment().await.unwrap().unwrap();
    for domain in [ENTRY_HOST, "example.com"] {
        assert_eq!(
            i.site.entry_serving(domain).await.unwrap(),
            CertifiedEntry {
                mount: Mount::parse(&i.mount).unwrap(),
                certificate: held.certificate.clone(),
                chain: held.chain.clone(),
            },
            "{domain}"
        );
    }
    for other in ["sid.example.com", "a.example.com", "example.org"] {
        not_served(&i, other).await;
    }

    // An empty list, unlike an absent one, removes the binding.
    bind(&i, &[]).await.unwrap();
    not_served(&i, "example.com").await;
    i.site.entry_serving(ENTRY_HOST).await.unwrap();
}

// A binding to an address the certificate does not list answers nothing,
// even for the very host of the entry that is certified: the administrator's
// choice is never replaced by another entry. Bug prevented: after an entry
// moves, people of a domain silently sent to a different one.
#[tokio::test]
async fn a_lapsed_binding_is_not_replaced_by_another_entry() {
    let i = installed().await;
    i.enrolled().await;
    let moved = "https://former.sid.example.com";
    let settings = WebSettings {
        served_domains: [ENTRY_HOST, "example.com"]
            .map(|domain| sid_core::models::ServedDomain {
                domain: domain.into(),
                mount: moved.into(),
            })
            .into(),
        revision: 1,
        ..Default::default()
    };
    assert!(
        i.storage
            .set_web_settings(
                &settings,
                None,
                None,
                AuditEntry::system("test", "served").into(),
            )
            .await
            .unwrap()
    );
    for domain in [ENTRY_HOST, "example.com"] {
        let answer = i.site.entry_serving(domain).await;
        assert!(undetermined(&answer), "{domain}: {answer:?}");
    }
    not_served(&i, "example.org").await;
}

/// Whether the domain was refused as held here without one entry to name.
fn undetermined<T>(answer: &Result<T, FederationSiteError>) -> bool {
    matches!(answer, Err(FederationSiteError::EntryUndetermined(_)))
}

// A certificate may list several entries, two of them on one host included.
// Their hosts then decide nothing: a domain is answered only where it is
// bound, and a host of theirs is refused as held here, never as somebody
// else's. Bug prevented: an ambiguous domain answered with whichever entry
// came first, or left to another installation of the same host.
#[test]
fn several_entries_answer_only_for_bound_domains() {
    let [first, second] = ["1", "2"].map(|digit| {
        let handle = digit.repeat(32);
        Mount::parse(&format!("https://{ENTRY_HOST}/i/{handle}")).unwrap()
    });
    let mounts = [first.clone(), second.clone()];
    assert!(undetermined(&entry_for(ENTRY_HOST, None, &mounts)));
    let other = entry_for("example.com", None, &mounts);
    assert!(matches!(other, Err(FederationSiteError::NotServed(_))));
    for mount in &mounts {
        assert_eq!(
            &entry_for("example.com", Some(mount.as_str()), &mounts).unwrap(),
            mount
        );
    }
    // The one that is left does not replace the one a domain was bound to.
    let left = &mounts[1..];
    assert!(undetermined(&entry_for(
        ENTRY_HOST,
        Some(first.as_str()),
        left
    )));
    assert_eq!(entry_for(ENTRY_HOST, None, left).unwrap(), second);
}

// Only whole lowercase domains are bound, each once, and only to an address
// the installation is entered at; a refusal stores nothing. Where a platform
// hosts the installation, the platform assigns the domains: none is bound
// and none is answered here. Bug prevented: a stored binding no lookup can
// ever match, or a second list of domains beside the platform's.
#[tokio::test]
async fn a_binding_that_cannot_serve_is_refused() {
    let mut i = installed().await;
    let mount = i.mount.clone();
    let (mount, elsewhere) = (mount.as_str(), "https://elsewhere.example.com");
    for refused in [
        vec![("Example.com", mount)],
        vec![("example.com.", mount)],
        vec![("example", mount)],
        vec![("192.0.2.1", mount)],
        vec![("", mount)],
        vec![("example.com", elsewhere)],
        vec![("example.com", "https://b.sid.example.com/")],
        vec![("example.com", mount), ("example.com", mount)],
    ] {
        let answer = bind(&i, &refused).await;
        assert!(
            matches!(
                answer,
                Err(WebSettingsError::InvalidField {
                    field: "served_domains",
                    ..
                })
            ),
            "{refused:?}: {answer:?}"
        );
    }
    assert!(bound(&i).await.is_empty());

    bind(&i, &[("example.org", mount), ("example.com", mount)])
        .await
        .unwrap();
    assert_eq!(
        bound(&i).await,
        ["example.com", "example.org"].map(|domain| (domain.to_owned(), mount.to_owned()))
    );

    i.enrolled().await;
    i.site.entry_serving("example.com").await.unwrap();
    i.site = i.site.served_on(shared(Some("example.net")));
    assert!(bind(&i, &[("example.net", mount)]).await.is_err());
    not_served(&i, "example.com").await;
}

/// The one domain the platform assigned; none stands for a catalog that
/// cannot be read.
struct Assigned(Option<&'static str>);

#[async_trait::async_trait]
impl AssignedDomains for Assigned {
    async fn serves(&self, domain: &str) -> Result<bool, SidError> {
        match self.0 {
            Some(assigned) => Ok(assigned == domain),
            None => Err(SidError::Storage("the catalog is away".into())),
        }
    }
}

/// A shared host whose platform assigned `domain` to the installation.
fn shared(domain: Option<&'static str>) -> SharedHost {
    SharedHost {
        origin: url::Url::parse("https://shared.example.com")
            .unwrap()
            .origin(),
        domains: Arc::new(Assigned(domain)),
    }
}

// An installation on a shared host answers for the domain the platform
// assigned to it, at its one certified entry, and for nothing else: not for
// the host of that entry, which its neighbours are entered at too. Without a
// certificate it answers nothing, and an assignment that cannot be read is
// asked again later. Bug prevented: people of a hosted organization never
// found under their own domain, a shared host's name taken for one tenant, or
// a catalog outage read as "no such site".
#[tokio::test]
async fn a_hosted_installation_serves_its_assigned_domain() {
    let mut i = installed().await;
    i.site = i.site.served_on(shared(Some("example.net")));
    not_served(&i, "example.net").await;

    i.enrolled().await;
    let entry = i.site.entry_serving("example.net").await.unwrap();
    assert_eq!(entry.mount, Mount::parse(&i.mount).unwrap());
    not_served(&i, ENTRY_HOST).await;
    not_served(&i, "a.example.net").await;

    i.site = i.site.served_on(shared(None));
    let unread = i.site.entry_serving("example.net").await.unwrap_err();
    assert!(unread.undecided(), "{unread:?}");
}
