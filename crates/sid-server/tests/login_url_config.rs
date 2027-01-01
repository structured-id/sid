// SPDX-License-Identifier: AGPL-3.0-only
//! The sign-in page the authorization endpoint sends users to, derived from
//! the account UI the deployment serves.

use sid_authn::system_integration::AccountPages;
use sid_server::init::sign_in_page as page_of;

const ISSUER: &str = "https://sid.example.com";

/// [`page_of`] an installation whose public URL is its issuer's.
fn sign_in_page(pages: Option<&AccountPages>, issuer: &str) -> anyhow::Result<Option<url::Url>> {
    page_of(pages, issuer, &issuer.parse().unwrap())
}

/// Account pages on the public URL's site are served though the issuer is
/// named by an address inside the private network: the ceremonies they run
/// reach the public host, which sets the cookie. Pages on neither site are
/// still refused.
#[test]
fn account_pages_on_the_public_site_are_served() {
    let public = "https://shop.example.net/".parse().unwrap();
    let issuer = "http://sid.internal.test:8080";
    let page = page_of(
        Some(&account("https://shop.example.net/account/")),
        issuer,
        &public,
    )
    .unwrap()
    .unwrap();
    assert_eq!(page.as_str(), "https://shop.example.net/account/login");
    assert!(
        page_of(
            Some(&account("https://other.example.org/")),
            issuer,
            &public
        )
        .is_err()
    );
}

fn account(url: &str) -> AccountPages {
    AccountPages::new(url).unwrap()
}

/// Without an account UI there is no sign-in page: the client then gets
/// `login_required` rather than a page invented for it.
#[test]
fn no_account_ui_no_sign_in_page() {
    assert!(sign_in_page(None, ISSUER).unwrap().is_none());
}

/// The account UI's sign-in route on the issuer's site is the page; another
/// sub-domain of the same site is that site.
#[test]
fn the_account_ui_route_is_the_sign_in_page() {
    let page = sign_in_page(Some(&account("https://sid.example.com/account/")), ISSUER)
        .unwrap()
        .unwrap();
    assert_eq!(page.as_str(), "https://sid.example.com/account/login");
    let page = sign_in_page(Some(&account("https://account.sid.example.com")), ISSUER)
        .unwrap()
        .unwrap();
    assert_eq!(page.as_str(), "https://account.sid.example.com/login");
    assert!(
        sign_in_page(
            Some(&account("http://localhost:9000/")),
            "http://localhost:8085"
        )
        .is_ok()
    );
}

/// An account UI on another site than the issuer host stops startup: its
/// ceremony responses could not set the IdP session cookie on the issuer
/// host.
#[test]
fn an_account_ui_on_another_site_is_refused() {
    for value in [
        "https://login.example.net/",
        "https://sid.example.com.evil.test/",
    ] {
        let error = sign_in_page(Some(&account(value)), ISSUER).unwrap_err();
        assert!(
            error.to_string().contains("same site"),
            "{value:?}: {error}"
        );
    }
}
