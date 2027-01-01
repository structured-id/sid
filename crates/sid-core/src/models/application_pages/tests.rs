// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

fn register(frontend: &str, purpose: PagePurpose, path: &str) -> Result<Url, InvalidPages> {
    ApplicationPages::register(frontend, [(purpose, path.to_owned())], None)
        .map(|pages| pages.url(purpose).unwrap())
}

/// A page is the frontend's prefix and the path, whichever of them ends or
/// does not end with a slash.
#[test]
fn a_page_stands_under_the_frontend_prefix() {
    for (frontend, page) in [
        ("https://a.example.com", "https://a.example.com/reset/new"),
        ("https://a.example.com/", "https://a.example.com/reset/new"),
        (
            "https://a.example.com/app",
            "https://a.example.com/app/reset/new",
        ),
        (
            "https://a.example.com/app/",
            "https://a.example.com/app/reset/new",
        ),
        (
            "http://localhost:9000/app",
            "http://localhost:9000/app/reset/new",
        ),
    ] {
        assert_eq!(
            register(frontend, PagePurpose::PasswordReset, "/reset/new")
                .unwrap()
                .as_str(),
            page
        );
    }
}

/// A path that could open anything but a page of the frontend would send a
/// reset proof there.
#[test]
fn a_path_leading_out_of_the_frontend_is_refused() {
    for path in [
        "reset",
        "",
        "//evil.example.com/reset",
        "/\\evil.example.com",
        "/../reset",
        "/a/../../reset",
        "/%2e%2e/reset",
        "/./reset",
        "/reset?next=x",
        "/reset#x",
        "/reset/{token}",
        "/reset/*",
        "/reset page",
        "https://evil.example.com/reset",
    ] {
        let refused = register(
            "https://a.example.com/app",
            PagePurpose::PasswordReset,
            path,
        )
        .unwrap_err();
        assert_eq!(refused.field, "pages.password_reset_path", "{path:?}");
    }
}

#[test]
fn a_frontend_is_a_plain_https_address() {
    for frontend in [
        "http://a.example.com",
        "ftp://a.example.com",
        "a.example.com",
        "https://user:secret@a.example.com",
        "https://a.example.com/?x=1",
        "https://a.example.com/#x",
        "http://localhost.example.com",
    ] {
        let refused = register(frontend, PagePurpose::SignIn, "/login").unwrap_err();
        assert_eq!(refused.field, "pages.frontend_url", "{frontend}");
    }
}

#[test]
fn a_registration_names_each_purpose_once_and_at_least_one() {
    let twice = ApplicationPages::register(
        "https://a.example.com",
        [
            (PagePurpose::SignIn, "/a".to_owned()),
            (PagePurpose::SignIn, "/b".to_owned()),
        ],
        None,
    );
    assert_eq!(twice.unwrap_err().field, "pages.sign_in_path");
    let none = ApplicationPages::register("https://a.example.com", [], None);
    assert_eq!(none.unwrap_err().field, "pages");
}

const A: &str = "https://a.example.com";
const B: &str = "https://b.example.com";

const C: &str = "https://c.example.com";

/// The reset page of `frontend` registered in place of `current`.
fn reset_page(frontend: &str, current: Option<&ApplicationPages>) -> ApplicationPages {
    ApplicationPages::register(
        frontend,
        [(PagePurpose::PasswordReset, "/reset".to_owned())],
        current,
    )
    .unwrap()
}

/// What a reset requested while `pages` are registered is bound to.
fn requested(pages: &ApplicationPages) -> BoundPage {
    pages
        .bind(PagePurpose::PasswordReset, ApplicationId::generate())
        .unwrap()
}

/// Whether `pages` still admit the reset `link` was requested for.
fn admits(pages: &ApplicationPages, link: &BoundPage) -> bool {
    pages.admits(
        PagePurpose::PasswordReset,
        link.requested_for.unwrap().registration.unwrap(),
    )
}

/// A changed address keeps what was requested for the earlier one going
/// there; a page removed and registered again does not revive it, however
/// quickly the one follows the other.
#[test]
fn a_replaced_address_stays_open_until_the_page_is_removed() {
    let first = reset_page(A, None);
    let to_a = requested(&first);
    assert_eq!(to_a.url.as_str(), "https://a.example.com/reset");
    let moved = reset_page(B, Some(&first));
    let to_b = requested(&moved);
    assert!(admits(&moved, &to_a));
    assert!(admits(&moved, &to_b));

    let without = ApplicationPages::register(
        B,
        [(PagePurpose::SignIn, "/login".to_owned())],
        Some(&moved),
    )
    .unwrap();
    assert!(!admits(&without, &to_a));
    assert!(!admits(&without, &to_b));

    let again = reset_page(B, Some(&without));
    assert!(!admits(&again, &to_a));
    assert!(!admits(&again, &to_b));
    assert!(admits(&again, &requested(&again)));
    // Removed altogether, the registration starts over as well.
    assert!(!admits(&reset_page(B, None), &to_b));
}

/// An ended address receives nothing more, also when it is registered
/// again; the page that stays keeps what was requested for it, also once it
/// is replaced in turn.
#[test]
fn an_ended_address_is_not_revived() {
    let first = reset_page(A, None);
    let to_a = requested(&first);
    let kept = reset_page(B, Some(&first));
    let to_b = requested(&kept);
    let ended = reset_page(B, Some(&kept)).end_previous();
    assert!(!admits(&ended, &to_a));
    assert!(admits(&ended, &to_b));

    let replaced = reset_page(C, Some(&ended));
    assert!(!admits(&replaced, &to_a));
    assert!(admits(&replaced, &to_b));
    assert!(admits(&replaced, &requested(&replaced)));

    let back = reset_page(A, Some(&replaced));
    assert!(!admits(&back, &to_a));
    assert!(admits(&back, &to_b));
}

/// An address returned to while it is still open goes on as it was: ending
/// the others leaves what was requested for it.
#[test]
fn an_open_address_returned_to_is_the_same_registration() {
    let first = reset_page(A, None);
    let to_a = requested(&first);
    let moved = reset_page(B, Some(&first));
    let to_b = requested(&moved);
    let back = reset_page(A, Some(&moved)).end_previous();
    assert!(admits(&back, &to_a));
    assert!(!admits(&back, &to_b));
}

/// Stores keep the registration as its JSON.
#[test]
fn a_registration_survives_its_stored_form() {
    let pages = ApplicationPages::register(
        "https://a.example.com/app",
        PagePurpose::ALL.map(|purpose| (purpose, "/page".to_owned())),
        Some(&reset_page(A, None)),
    )
    .unwrap();
    let stored = serde_json::to_string(&pages).unwrap();
    assert_eq!(
        serde_json::from_str::<ApplicationPages>(&stored).unwrap(),
        pages
    );
}

/// A frontend's origin is open from its registration until its address is
/// ended, beside the one that replaced it, each as a browser sends it: no
/// path, no default port.
#[test]
fn a_former_frontend_is_open_until_its_address_is_ended() {
    let open = |pages: &ApplicationPages| {
        let mut origins: Vec<String> = pages.open_origins().collect();
        origins.sort();
        origins.dedup();
        origins
    };
    let first = reset_page("https://a.example.com:443/app", None);
    assert_eq!(open(&first), ["https://a.example.com"]);
    let moved = reset_page("https://b.example.com:8443", Some(&first));
    assert_eq!(
        open(&moved),
        ["https://a.example.com", "https://b.example.com:8443"]
    );
    assert_eq!(open(&moved.end_previous()), ["https://b.example.com:8443"]);
}
