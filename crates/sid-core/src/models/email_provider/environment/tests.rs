use std::convert::Infallible;

use secrecy::ExposeSecret;

use super::*;

/// What the environment made of `set` configures.
fn read(set: &[(&str, &str)]) -> Result<Option<EmailProviderConfig>, EnvironmentError> {
    from_environment(|name| {
        Ok::<_, Infallible>(
            set.iter()
                .find(|(given, _)| *given == name)
                .map(|(_, value)| (*value).to_owned()),
        )
    })
}

/// The variable that stops the start with `set`.
fn refusal(set: &[(&str, &str)]) -> &'static str {
    match read(set) {
        Err(e) => e.variable,
        Ok(_) => panic!("accepted {set:?}"),
    }
}

/// A file holding `content`, removed with the test.
struct File(std::path::PathBuf);

impl File {
    fn holding(content: &str) -> Self {
        let path = std::env::temp_dir().join(format!("sid-mail-{}", uuid::Uuid::now_v7()));
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

const GOOGLE: [(&str, &str); 4] = [
    (PROVIDER, "google"),
    (AUTH, "app-password"),
    (USERNAME, "noreply@sid.example.com"),
    (PASSWORD, "app-password-value"),
];

/// Nothing set configures nothing, and a template's empty values are unset.
#[test]
fn nothing_set_is_no_provider() {
    assert!(read(&[]).unwrap().is_none());
    assert!(read(&[(PROVIDER, ""), (PASSWORD, "")]).unwrap().is_none());
}

/// The published Compose files start as they are, once the secret they mount
/// exists. Bug prevented: an example naming a variable or value the server
/// refuses.
#[test]
fn the_published_examples_are_accepted() {
    let secret = File::holding("a-secret\n");
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/mail");
    for (example, provider) in [
        ("google-app-password", "google"),
        ("google-service-account", "google"),
        ("google-relay", "google-relay"),
        ("microsoft365", "microsoft365"),
        ("custom", "custom"),
    ] {
        let text = std::fs::read_to_string(format!("{examples}/{example}.yaml")).unwrap();
        let set: Vec<(&str, &str)> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("SID_"))
            .map(|line| line.split_once(": ").unwrap())
            .map(|(name, value)| match value.starts_with("/run/secrets/") {
                true => (name, secret.path()),
                false => (name, value),
            })
            .collect();
        for (name, _) in &set {
            assert!(VARIABLES.contains(name), "{example}: {name}");
        }
        let config = read(&set).unwrap().unwrap();
        assert_eq!(config.server.provider(), provider, "{example}");
    }
}

/// Each ready path needs only its account; SID supplies the rest.
#[test]
fn every_ready_path_is_read() {
    let google = read(&GOOGLE).unwrap().unwrap();
    assert_eq!(google.server, MailServer::Google);
    assert_eq!(google.auth_type, SmtpAuthMethod::UsernamePassword);
    assert_eq!(google.password.expose_secret(), "app-password-value");
    assert_eq!(google.sender_address(), "noreply@sid.example.com");
    assert_eq!(google.from_display_name, "StructuredID");

    let mut relay = GOOGLE;
    relay[0].1 = "google-relay";
    assert_eq!(
        read(&relay).unwrap().unwrap().server,
        MailServer::GoogleRelay
    );

    let key = File::holding("{\"client_email\":\"x\"}\n");
    let service = read(&[
        (PROVIDER, "google"),
        (AUTH, "service-account"),
        (USERNAME, "noreply@sid.example.com"),
        (SERVICE_ACCOUNT_KEY_FILE, key.path()),
    ])
    .unwrap()
    .unwrap();
    let tokens = service.xoauth2.unwrap();
    assert_eq!(tokens.provider, XOAuth2Provider::Google);
    assert_eq!(tokens.user_email, "noreply@sid.example.com");
    assert_eq!(
        tokens.service_account_key.unwrap().expose_secret(),
        "{\"client_email\":\"x\"}"
    );

    let microsoft = read(&[
        (PROVIDER, "microsoft365"),
        (AUTH, "client-credentials"),
        (USERNAME, "noreply@sid.example.com"),
        (TENANT_ID, "tenant"),
        (CLIENT_ID, "client"),
        (CLIENT_SECRET, "client-secret"),
        (FROM_ADDRESS, "accounts@sid.example.com"),
        (FROM_NAME, "Example"),
        (REPLY_TO, "help@sid.example.com"),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(microsoft.server, MailServer::Microsoft365);
    assert_eq!(microsoft.xoauth2.unwrap().provider, XOAuth2Provider::M365);
    assert_eq!(microsoft.from_address, "accounts@sid.example.com");
    assert_eq!(microsoft.from_display_name, "Example");
    assert_eq!(microsoft.reply_to, "help@sid.example.com");
}

/// A custom server is addressed in full, and its XOAUTH2 tokens are those of
/// the credentials given.
#[test]
fn a_custom_server_is_read() {
    let custom = |sign_in: &[(&'static str, &'static str)]| {
        let mut set = vec![
            (PROVIDER, "custom"),
            (HOST, "smtp.sid.example.com"),
            (PORT, "465"),
            (ENCRYPTION, "tls"),
            (FROM_ADDRESS, "noreply@sid.example.com"),
        ];
        set.extend_from_slice(sign_in);
        read(&set).unwrap().unwrap()
    };
    let open = custom(&[(AUTH, "none")]);
    assert_eq!(
        open.server,
        MailServer::Custom {
            host: "smtp.sid.example.com".into(),
            port: 465,
            encryption: SmtpEncryption::SslTls,
        }
    );
    assert_eq!(open.auth_type, SmtpAuthMethod::None);
    let password = custom(&[(AUTH, "password"), (USERNAME, "mailer"), (PASSWORD, "pass")]);
    assert_eq!(password.auth_type, SmtpAuthMethod::UsernamePassword);
    let tokens = custom(&[
        (AUTH, "xoauth2"),
        (USERNAME, "noreply@sid.example.com"),
        (TENANT_ID, "tenant"),
        (CLIENT_ID, "client"),
        (CLIENT_SECRET, "client-secret"),
    ]);
    assert_eq!(tokens.xoauth2.unwrap().provider, XOAuth2Provider::M365);
}

/// A mounted secret loses the one line break its file ends with, whichever
/// system wrote it, and nothing else.
#[test]
fn a_mounted_secret_loses_one_line_break() {
    for (content, secret) in [
        ("value", "value"),
        ("value\n", "value"),
        ("value\r\n", "value"),
        ("value\n\n", "value\n"),
        (" value ", " value "),
    ] {
        let file = File::holding(content);
        let config = read(&[
            GOOGLE[0],
            GOOGLE[1],
            GOOGLE[2],
            (PASSWORD_FILE, file.path()),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(config.password.expose_secret(), secret, "{content:?}");
    }
}

/// Every mistake stops the start naming the variable to correct.
#[test]
fn a_mistake_names_its_variable() {
    let file = File::holding("value");
    let empty = File::holding("\n");
    let with = |more: &[(&'static str, &str)]| {
        let mut set: Vec<(&str, &str)> = more.to_vec();
        set.extend(
            GOOGLE
                .iter()
                .filter(|(name, _)| more.iter().all(|(given, _)| given != name)),
        );
        refusal(&set)
    };
    // Missing: an empty value is unset.
    assert_eq!(with(&[(PROVIDER, "")]), PROVIDER);
    assert_eq!(with(&[(AUTH, "")]), AUTH);
    assert_eq!(with(&[(USERNAME, "")]), USERNAME);
    assert_eq!(with(&[(PASSWORD, "")]), PASSWORD);
    assert_eq!(refusal(&[(REPLY_TO, "help@sid.example.com")]), PROVIDER);
    // Unknown.
    assert_eq!(with(&[(PROVIDER, "gmail")]), PROVIDER);
    assert_eq!(with(&[(AUTH, "password")]), AUTH);
    // Foreign to the provider or the sign-in.
    assert_eq!(with(&[(PROVIDER, "microsoft365")]), AUTH);
    assert_eq!(
        with(&[(PROVIDER, "google-relay"), (AUTH, "service-account")]),
        AUTH
    );
    assert_eq!(with(&[(HOST, "smtp.sid.example.com")]), HOST);
    assert_eq!(with(&[(PORT, "587")]), PORT);
    assert_eq!(with(&[(ENCRYPTION, "none")]), ENCRYPTION);
    assert_eq!(with(&[(TENANT_ID, "tenant")]), TENANT_ID);
    assert_eq!(
        with(&[(SERVICE_ACCOUNT_KEY_FILE, file.path())]),
        SERVICE_ACCOUNT_KEY_FILE
    );
    // Both forms of one secret, and files that hold none.
    assert_eq!(with(&[(PASSWORD_FILE, file.path())]), PASSWORD);
    assert_eq!(
        with(&[(PASSWORD, ""), (PASSWORD_FILE, empty.path())]),
        PASSWORD_FILE
    );
    assert_eq!(
        with(&[(PASSWORD, ""), (PASSWORD_FILE, "/nonexistent/secret")]),
        PASSWORD_FILE
    );
    // A custom server's own values.
    let custom = [
        (PROVIDER, "custom"),
        (AUTH, "none"),
        (HOST, "smtp.sid.example.com"),
        (PORT, "25"),
        (ENCRYPTION, "none"),
        (FROM_ADDRESS, "noreply@sid.example.com"),
    ];
    assert!(read(&custom).unwrap().is_some());
    for (name, wrong) in [
        (HOST, ""),
        (PORT, ""),
        (PORT, "0"),
        (PORT, "70000"),
        (ENCRYPTION, ""),
        (ENCRYPTION, "ssl"),
        (FROM_ADDRESS, ""),
    ] {
        let set = custom.map(|(given, value)| (given, if given == name { wrong } else { value }));
        assert_eq!(refusal(&set), name, "{wrong:?}");
    }
}

/// A refusal carries no secret: it is written to the startup log.
#[test]
fn a_refusal_never_shows_a_secret() {
    let file = File::holding("file-secret-value");
    let Err(refused) = read(&[
        GOOGLE[0],
        GOOGLE[1],
        GOOGLE[2],
        GOOGLE[3],
        (PASSWORD_FILE, file.path()),
    ]) else {
        panic!("both forms of one secret were accepted");
    };
    let text = refused.to_string();
    assert!(!text.contains("app-password-value") && !text.contains("file-secret-value"));
}
