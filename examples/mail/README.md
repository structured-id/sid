# Sending mail from an installation

Connect an installation to a mail provider, so that it can send password reset
links, sign-in links and codes. Until mail is configured these are refused as
not configured, and the startup log says that the mail channel is unavailable.

You name the provider and how to sign in to it. SID knows the server, the port,
the encryption and the token address.

| You have | Provider | Sign-in | Compose file |
|---|---|---|---|
| A Google account with 2-Step Verification | `google` | `app-password` | [google-app-password.yaml](google-app-password.yaml) |
| Google Workspace and a service account | `google` | `service-account` | [google-service-account.yaml](google-service-account.yaml) |
| Google Workspace with the SMTP relay | `google-relay` | `app-password` | [google-relay.yaml](google-relay.yaml) |
| Microsoft 365 | `microsoft365` | `client-credentials` | [microsoft365.yaml](microsoft365.yaml) |
| Any other SMTP server | `custom` | `password`, `none` or `xoauth2` | [custom.yaml](custom.yaml) |

## Two places for the settings

- **The console**, Settings, Email. SID stores the settings in the
  installation's database, with the credentials sealed.
- **The environment**, the `SID_SMTP_*` variables below. They apply while
  nothing is stored, and are never copied into the database: change the secret
  and restart, and the new one is in use.

Settings saved in the console win from then on. The startup log and the console
name the source in use.

A mistake in the variables stops the start with the name of the variable, also
when stored settings are in use.

## Start with a Compose file

Each file adds mail to the installation of
[docker-compose.embedded.yml](../../docker-compose.embedded.yml). From the root
of this repository:

1. Put the credential in a file beside `docker-compose.embedded.yml`, named as
   the Compose file below names it. Keep it out of version control. SID runs as
   an unprivileged user, so the file must be readable by it inside the
   container.
2. Edit the addresses in the Compose file you chose.
3. Start the installation:

   ```bash
   docker compose -f docker-compose.embedded.yml -f examples/mail/google-app-password.yaml up -d
   ```

4. Sign in to the console as the administrator, open Settings, Email, and send
   a test message. It goes to your own address. SID waits up to 10 seconds for
   the provider and tells you when it cannot know whether the message was
   taken.

## Google account with an app password

1. Turn on 2-Step Verification for the account.
2. Create an app password at <https://myaccount.google.com/apppasswords>.
3. Save it as `mail-password.txt`.

The option can be missing for an organization's account, for an account whose
2-Step Verification uses security keys only, and under Advanced Protection.
Changing the Google password revokes every app password.
[Google's conditions](https://support.google.com/accounts/answer/185833)

## Google Workspace with a service account

1. In Google Cloud, create a service account and a JSON key for it. Save the
   key as `mail-service-account.json`.
2. In the Workspace Admin console, under domain-wide delegation, authorize the
   service account's client ID for the scope `https://mail.google.com/`.
3. Set `SID_SMTP_USERNAME` to the mailbox to send from.

## Google Workspace SMTP relay

1. In the Admin console, open the SMTP relay service of Gmail's routing
   settings, choose the allowed senders, and require SMTP authentication and
   TLS.
2. Create an app password for the account that signs in, as above, and save it
   as `mail-password.txt`.
3. Set `SID_SMTP_USERNAME` to that account and `SID_SMTP_FROM_ADDRESS` to the
   sender, when it is another address.

A relay that admits by IP address alone is the `custom` provider with the
sign-in `none`.
[Google's relay setup](https://knowledge.workspace.google.com/admin/gmail/advanced/route-outgoing-smtp-relay-messages-through-google)

## Microsoft 365

Exchange Online is turning off password sign-in for SMTP, so SID signs in as an
application.

1. In Microsoft Entra, register an application. Under API permissions add the
   application permission `SMTP.SendAsApp` of Office 365 Exchange Online and
   grant admin consent.
2. Create a client secret and save its value as `mail-client-secret.txt`.
3. In Exchange Online PowerShell, let the application use the mailbox. The
   object ID is the one shown under **Enterprise applications**, not under App
   registrations:

   ```powershell
   New-ServicePrincipal -AppId <client-id> -ObjectId <enterprise-application-object-id>
   Add-MailboxPermission -Identity noreply@example.com -User <enterprise-application-object-id> -AccessRights FullAccess
   Set-CASMailbox -Identity noreply@example.com -SmtpClientAuthenticationDisabled $false
   ```

4. Set `SID_SMTP_TENANT_ID`, `SID_SMTP_CLIENT_ID` and `SID_SMTP_USERNAME`, the
   mailbox to send from.

Personal Outlook.com accounts are not supported.

## The address in the links

Links open the installation's own account pages at its **public URL**, a setting
in the console (Settings, General). It starts as the address of `SID_ISSUER`.
Set it when users reach the installation at another address, for example behind
a reverse proxy; the issuer stays as it is. The next message uses the new
address. Headers of a request never choose it.

The page that replaces a password needs only the public URL. Signing in to the
account pages afterwards goes through the sign-in endpoint of the issuer, so
your users' browsers must be able to open the address of `SID_ISSUER` as well.

A server built without its own web UI sends links to the account pages you
serve at `SID_ACCOUNT_URL`. The session cookie belongs to one host by default,
so a sign-in at pages on a subdomain of the public URL does not carry over to
the issuer. It does when the cookie covers the domain and all its subdomains
(Settings, General). Choose that only if you trust every host under the domain,
including ones added later: each of them receives the session cookie.
Otherwise serve the pages on the host of the public URL.

An application can have its own pages for these links. Register them in the
console with the application: the address of its frontend and the path of each
page. Which page a link opens depends on how it was requested:

| Request | The link opens |
|---|---|
| Your application calls the API with its `client_id` | The application's page for this action. Without that page the call fails with `FAILED_PRECONDITION`, reason `FEATURE_NOT_CONFIGURED`, for any account, and nothing is sent |
| The user came to the installation's sign-in page from your application | The application's page if it has one, otherwise the installation's page |
| The user recovers the account on the installation's own pages | The installation's page |

After a reset on the installation's page that began at your application, the
user can return to the application if it registered a return page.

Your pages may call the installation's API from the address of the registered
frontend; browsers are let through without another setting. When you change that
address, new links open at the new one. Links already sent, and the calls of the
pages they open, work at the earlier address until you end it. Disabling the
application's client closes both.

A sign-in page and a page for emailed sign-in links must be on the same site as
the public URL (`app.example.com` beside `id.example.com`): a browser keeps no
session cookie from another site. After the public URL moves to another site,
such links open the installation's page, or the call that names the application
fails as in the table. Password reset, registration and invitation pages may be
on any site.

Passkeys work at one address, `SID_RP_ORIGIN`. Sign-in and registration pages
your application serves at another address offer the password, and link to the
installation's own page for a passkey when that page is at `SID_RP_ORIGIN`.

## Variables

| Variable | Meaning |
|---|---|
| `SID_SMTP_PROVIDER` | `google`, `google-relay`, `microsoft365` or `custom`. Required when any other variable here is set |
| `SID_SMTP_AUTH` | The sign-in, from the table above. Required |
| `SID_SMTP_USERNAME` | The account, or the mailbox to send from |
| `SID_SMTP_PASSWORD` or `SID_SMTP_PASSWORD_FILE` | App password or SMTP password |
| `SID_SMTP_TENANT_ID`, `SID_SMTP_CLIENT_ID` | The Microsoft 365 application |
| `SID_SMTP_CLIENT_SECRET` or `SID_SMTP_CLIENT_SECRET_FILE` | Its client secret |
| `SID_SMTP_SERVICE_ACCOUNT_KEY_FILE` | The Google service account's JSON key |
| `SID_SMTP_HOST`, `SID_SMTP_PORT`, `SID_SMTP_ENCRYPTION` | For `custom` only. Encryption is `starttls`, `tls` or `none` |
| `SID_SMTP_FROM_ADDRESS` | The sender. The account's address unless set; required for `custom` |
| `SID_SMTP_FROM_NAME`, `SID_SMTP_REPLY_TO` | The sender's name and where answers go |

Prefer the `_FILE` form: it names a file that Docker, Podman or Kubernetes
mounts. Setting both forms of one secret is refused.

## When a message does not arrive

| What you see | What to do |
|---|---|
| The server does not start and names a variable | Correct that variable; the message says what it expects |
| Email is not configured | Neither the console nor the environment holds settings |
| The provider did not take the message | The server log has the provider's answer. For Google, check that the app password still exists. For Microsoft 365, check the admin consent and the mailbox permission |
| The outcome is unknown | The provider took too long to answer. Look for the message before sending another |
| The message arrives, the link does not open | Correct the public URL in the console and request a new link |
