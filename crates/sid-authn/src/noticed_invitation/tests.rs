// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

fn labels() -> InviteDisplay {
    InviteDisplay {
        inviter_name: "<i>Alex</i>".into(),
        destination_name: "Sunday lunch".into(),
    }
}

// Both channels say who invites, to what and from which host; names given
// elsewhere are escaped in HTML, and only the mail shows the address. Bug
// prevented: another installation's markup in a mail sent from here.
#[test]
fn names_from_elsewhere_are_shown_as_text() {
    let labels = labels();
    let noticed = NoticedInvitation {
        open_url: "https://b.sid.example.com/auth/invitations/x",
        application: Some("Recipes"),
        display: Some(&labels),
    };
    let pushed = noticed.pushed().unwrap();
    let said = "<i>Alex</i> invited you to Sunday lunch in Recipes at b.sid.example.com.";
    assert_eq!(pushed.body, said);
    assert_eq!(pushed.opens.as_deref(), Some(noticed.open_url));

    let mailed = noticed.mailed(noticed.open_url, "Told.").unwrap();
    assert_eq!(mailed.subject, pushed.subject);
    assert_eq!(mailed.opens, None);
    assert!(!mailed.body.contains("<i>"), "{}", mailed.body);
    let text = mailed.body_text.unwrap();
    assert!(text.contains(said) && text.contains(noticed.open_url));
}

// Without labels or an application the host alone is named; an address with
// no host is told to nobody.
#[test]
fn an_invitation_always_names_its_host() {
    let noticed = NoticedInvitation {
        open_url: "https://b.sid.example.com/auth/invitations/x",
        application: None,
        display: None,
    };
    assert_eq!(
        noticed.pushed().unwrap().body,
        "You are invited to b.sid.example.com."
    );
    let nowhere = NoticedInvitation {
        open_url: "mailto:x",
        ..noticed
    };
    assert_eq!(nowhere.pushed().unwrap_err(), NoHost);
    assert_eq!(nowhere.mailed("x", "Told.").unwrap_err(), NoHost);
}
