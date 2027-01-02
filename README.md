# StructuredID Community Edition

StructuredID signs users in to your applications and checks what they may
do there. You run it yourself: your installation manages its own local
accounts and their access.

- **For a developer:** add sign-in and access checks to an application
  without writing an account system.
- **For an administrator:** manage the users of your installation, their
  sign-in methods and their roles from a web console.

One installation serves your applications. Local sign-in works on its own:
it needs no account at structured.id and no outside service. Federation is
optional, in a delivery that supports the platform you choose.

What an installation gives you:

- an OpenID Connect and OAuth 2.0 provider your applications sign users in
  with, through any conforming client library;
- password sign-in in which the server never receives the password (OPAQUE),
  and passkeys;
- an account page where users manage their own sign-in methods and sessions;
- an administration console for users, applications, roles and settings;
- permission checks for your applications and their APIs;
- user provisioning from an HR system or identity manager over SCIM 2.0;
- sign-in links and one-time codes by email, where an administrator has
  enabled them and configured a mail provider.

## Two ways to use it

**A server beside your application.** Run the published image and point your
application at it as an OpenID Connect provider. The application needs only a
client library; it does not embed anything. Two images are published:

| Image | Storage |
|---|---|
| `ghcr.io/structured-id/sid:embedded` | SQLite on its own volume; nothing else to run |
| `ghcr.io/structured-id/sid:latest` | Your PostgreSQL server, or a CoordiNode server |

Both run as a separate process; `embedded` names the image that carries its
own database, not a library.

**The engine inside a Rust application.** The `structured-id` crate
([crates/sid](crates/sid), library name `sid`) opens an installation over the
storage you give it and offers sign-in, accounts, OAuth and administration as
a Rust API, with no network transport and no web UI of its own; the UI is
optional. Use it from this repository at a release tag; it is not published
on crates.io. It is licensed as the rest of the repository (see
[License](#license)).

The authorization core can be tried by itself, without opening an
installation: `cargo run -p sid-authz --example role_administration` walks
through granting a role, using it, the refusals and the revocation.

## Quick start

The embedded image runs a complete installation with no database or broker
to set up. It serves the account pages and the administration console from
the same address. The port is published on this machine only:

```bash
docker run -d --name sid -p 127.0.0.1:8080:8080 \
  -e SID_ISSUER=http://localhost:8080 \
  -e SID_RP_ORIGIN=http://localhost:8080 \
  -e SID_RP_ID=localhost \
  -v sid-data:/var/lib/sid \
  ghcr.io/structured-id/sid:embedded
```

1. **Claim the installation.** Until it has an administrator, the server
   logs a claim token at startup (`docker logs sid`, the line "No
   administrator yet"). Open <http://localhost:8080/account/register>,
   register, and enter the token: that account becomes the administrator.
2. **Use your account** at <http://localhost:8080/account/>.
3. **Open the console** at <http://localhost:8080/admin/>. It works in the
   session you already have, with no second sign-in. The console checks your
   rights on every call: an account that does not administer the
   installation is refused (`the caller may not perform this operation`).

Next, sign users in to an application of your own:
[examples/compose-web-app](examples/compose-web-app/README.md) adds an
installation to a Compose project, registers a web application in the
console and signs in from the application's own link, with the checks that
another account and a request with no session are refused.

## Running it for real

- **Issuer.** `SID_ISSUER` is the installation's issuer. An application
  recognises an account by the pair of issuer and subject, and takes the
  issuer from its own registration, so keep the issuer stable. A public
  installation needs an `https://` issuer. Where the sign-in pages or the
  console are shown can change without changing it.
- **Passkeys.** `SID_RP_ORIGIN` is the exact origin of the sign-in pages and
  `SID_RP_ID` the domain passkeys are registered for: that origin's host or a
  parent domain of it. Passkeys stay bound to the RP ID, so choose it before
  users enroll. An installation without a domain, reached at an IP address
  for example, leaves both unset: users sign in with a password and an
  authenticator app, and passkeys are not offered. A sign-in policy that
  requires a passkey then refuses the sign-in. The server does not start with
  only one of the two set.
- **Data with SQLite.** The volume at `/var/lib/sid` holds the
  installation's database and its keys. Back them up together.
- **Data with PostgreSQL.** The `latest` image uses PostgreSQL unless told
  otherwise: it takes `SID_DATABASE_URL` and keeps the installation's keys on
  the same volume. A restore needs both a backup of the database and those
  keys; neither restores the installation alone
  ([sid-migrate](crates/sid-migrate/README.md) describes the archive and the
  keys). The image does not fall back to SQLite when the database cannot be
  reached.
- **Data with CoordiNode.** The `latest` image keeps the installation's
  records on a CoordiNode server when `SID_STORAGE_BACKEND=coordinode`, in the
  namespace `SID_STORAGE_COORDINODE_NAMESPACE` names at
  `SID_STORAGE_COORDINODE_ENDPOINT`. Create that namespace before the first
  start: the installation uses it and never creates one. The keys stay on the
  volume, as with PostgreSQL.
- **Mail.** Password reset and sign-in links need a mail provider: Google,
  Microsoft 365 or any SMTP server, named in the console or in `SID_SMTP_*`
  variables. [examples/mail](examples/mail/README.md) has the steps and a
  Compose file for each.
- **Who may register.** Decide it before the address is public (console,
  enrollment settings).
  [Inviting users](#inviting-users) keeps it closed to everyone else.
- **Addresses.** The address users reach the installation at and the console's
  address are installation settings:
  [The addresses behind a proxy](#the-addresses-behind-a-proxy).

| Variable | Default in the images | Meaning |
|---|---|---|
| `SID_ISSUER` | none, required | The installation's issuer |
| `SID_RP_ORIGIN` | unset | Origin of the sign-in pages, where passkeys are used; without it and `SID_RP_ID` there are no passkeys |
| `SID_RP_ID` | unset | Domain passkeys are registered for: the origin's host or a parent of it; set together with `SID_RP_ORIGIN` |
| `SID_STORAGE_BACKEND` | `postgresql` in the `latest` image | `postgresql` or `coordinode` |
| `SID_DATABASE_URL` | none, required with PostgreSQL | PostgreSQL connection string |
| `SID_STORAGE_COORDINODE_ENDPOINT` | none, required with CoordiNode | The CoordiNode server's gRPC address |
| `SID_STORAGE_COORDINODE_NAMESPACE` | none, required with CoordiNode | The namespace the operator created for the installation |
| `SID_DATABASE_MAX_CONNECTIONS` | `20` | Most connections one process opens to PostgreSQL; each replica opens its own |
| `SID_BIND` | `0.0.0.0:8080` | HTTP address: sign-in, the account pages, the console, SCIM |
| `SID_GRPC_BIND` | `0.0.0.0:50051` | gRPC address of the API |
| `SID_ADMIN_CONTACT` | unset | Optional administrator contact shown in the site's admin settings |
| `SID_EDGE_TRUSTED_PROXIES` | unset | Proxies in front of the HTTP address, comma-separated addresses or networks |
| `SID_EDGE_CLIENT_HEADER` | `x-forwarded-for` | What those proxies report the client in: `x-forwarded-for` or `x-real-ip` |
| `SID_GRPC_TRUSTED_PROXIES` | unset | Proxies in front of the gRPC address, set separately |
| `SID_GEOIP_MMDB_PATH` | the bundled country database | Database file that says where a client address is |
| `RUST_LOG` | `sid=info` | Log level |

### Where a sign-in comes from

Country rules look the client address up in a database file inside the image;
no address is sent anywhere. The bundled database knows countries only. The
impossible travel rule measures distances and needs coordinates: mount a city
database in the MaxMind DB format (DB-IP and MaxMind publish them) and name it
in `SID_GEOIP_MMDB_PATH`. The server does not start when the named file cannot
be read.

A build of your own, outside the images, has no database until you name one,
and evaluates neither rule.

### Inviting users

With the enrollment mode **Invite Only**, a registration needs an invitation.
The console creates one (**Create Invite**) or many (**Bulk Generate**) and
copies the links for you to deliver.

SID can also deliver a single invitation itself. Name its receiver in
`CreateInviteRequest.destination`:

- `email`: SID mails the link through the installation's mail provider. Without
  a provider the call is refused with `FAILED_PRECONDITION`, for every address
  alike and also when browser notifications are set up. An installation that is
  a member of the federation leaves the delivery to the installation that
  serves the address, and needs no provider for it.
- `local_username`: the invitation appears in the account of the user who holds
  that username here. No email address is needed; when the user has a confirmed
  primary one and a mail provider is set up, SID mails the link there too.
- `federated_username`: a user of another StructuredID installation, found
  through that installation, such as `alice#acme.example`. Only an installation
  that is a member of the federation can deliver to one; any other is refused
  with `FAILED_PRECONDITION`.

When the receiver already has an account here (the one that confirmed exactly
that email address, or that holds the username) and notifications are on in
one of its browsers, SID sends the invitation there first, and mails only if no
browser could take it. Users choose the channels in their account.
[Notifications in the browser](#notifications-in-the-browser) turns this on.

The answer is the same whether or not anyone holds the username, and neither
the answer nor the list of invitations shows the receiver. An invitation that
is revoked, used up or expired before SID delivers it is not delivered.

A forwarded invitation proves nothing about a mailbox. A user who registers
with an invitation mailed to an address confirms that address first, with the
code from a separate message.

An invitation leads to the installation's own registration page or to an
application's. For the second, register the application's pages in the console
with the application, the address of its frontend and the path of its
invitation page, then choose the application in the invitation. Any active
application of the installation that has an invitation page can be chosen,
whichever project it is in. The page registers the user through the API and
needs the code from the link.

A service of yours can invite as well: `EnrollmentService.CreateInvite`, or
`BulkCreateInvites`, with a machine user's own token. The token carries the
scope `enrollment.invite.create`, and a role assigned to the machine user
permits that action on the installation's API: the scope alone is not enough.
Name the application in `application_id`, then either name the receiver in
`destination` (`CreateInvite` only) or deliver `Invite.link` yourself, exactly
as the answer gives it. Both calls need an `idempotency-key` and the
`sid-operation-period` that
`OperationService.GetOperationPeriod` returns: repeat a call whose answer was
lost with the same pair, and it creates no second invitation.

A refused call creates nothing. An unknown or inactive application is
`NOT_FOUND`; an active one without an invitation page is
`FAILED_PRECONDITION`, reason `FEATURE_NOT_CONFIGURED`.

#### What the user was invited to

An application can learn, once the user has signed in, which of its own
invitations they accepted:

1. Create the invitation with `application_payload`: up to 4096 bytes of your
   own, such as the identifier of an event. Nobody is shown them. A service
   that attaches them also needs the role that permits
   `enrollment.invite.create` on the application itself: assign it in the
   scope `application:<application_id>`.
2. Your invitation page receives `invite`, the code, or `invitation`, a
   reference without one, in its address. Send the user to sign in with the
   same parameter in the authorization request, the installation's enrollment
   API (`<issuer>/enrollment`) as `resource`, and the scope
   `enrollment.acceptance.read` among the requested ones. Allow the
   application that scope in the console first.
3. Redeem the code and call `EnrollmentService.GetAcceptedInvitation` with the
   access token of that sign-in. It answers the invitation and your bytes,
   unchanged.

After a lost answer, read again, or have the user sign in again with the same
invitation: the result is the same, for the same subject. `NOT_FOUND` means
that this sign-in accepted no invitation, or that the result is no longer
kept: store what you need when you first read it.

### Notifications in the browser

SID sends Web Push to the browsers in which users turned notifications on.
Give the installation a VAPID key pair of its own; any Web Push tool makes one,
for example `npx web-push generate-vapid-keys`.

| Variable | Meaning |
|---|---|
| `SID_VAPID_SUBJECT` | How a push service reaches you: a `mailto:` or `https:` address |
| `SID_VAPID_PUBLIC_KEY` | The public key, base64url |
| `SID_VAPID_PRIVATE_KEY` | The private key, base64url. Keep it secret |
| `SID_WEB_PUSH_REACH` | `public` (default): push services on public addresses only. `network`: also one on your own network |

Set the first three together: the server does not start with only some of them,
and sends no Web Push without them. Keep the pair: browsers subscribed with the
old public key get nothing after it changes until their users turn
notifications on again. The server needs to reach the browsers' push services
over HTTPS.

Signing out, or removing the device's session, ends the notifications in that
browser; a session that only ran out does not.

### The addresses behind a proxy

Three addresses are separate. None of them follows the `Host` or a forwarding
header of a request.

| Address | Where it is set | What uses it |
|---|---|---|
| The issuer | `SID_ISSUER`, kept from the first start | The identity of accounts in applications, and their sign-in endpoints. Keep it stable |
| Public URL | Console: Settings, General | The links in mail, and the host of the session cookie. It starts as the address of the issuer |
| Console URL | Console: Settings, General | The console: another path on the installation's address, or a host of the same site. It starts as `/admin/` |

Put the installation on a host of its own at the proxy and pass the whole host
through: besides `/account/` and `/admin/`, sign-in uses paths at its root.
The issuer can stay another address, as long as your users' browsers can open
it too: signing in to the account pages and to applications goes through it.

A member of the federation can also answer for domains other than its own
host, so that `alice#acme.example` is found at `https://login.acme.example`:

1. Bind the domain to one of the installation's registered sign-in addresses:
   Console: Settings, General, Domains, or
   `UpdateInstallationAddressesRequest.served_domains`.
2. Publish where the domain is served, and sign the zone with DNSSEC when the
   certificate at the target is not one for the domain itself:

   ```
   _structuredid._tcp.acme.example. 3600 IN SRV 0 0 443 login.acme.example.
   ```

Without the record the domain itself is asked, on port 443. A record whose
only target is `.` says that the domain takes no part. The binding is a route
and proves no ownership of the domain.

[The address in the links](examples/mail/README.md#the-address-in-the-links)
covers links that open an application's own pages, and account pages served
apart from the server.

### Client addresses behind a proxy

Sign-in limits and CAPTCHA count attempts per client address. With nothing
set, every connection's peer is the client: right when clients connect to
the installation directly, and wrong behind a reverse proxy or load
balancer, where every request would come from the proxy. Name the proxies,
and only them: their report of the client is believed, a client's own
forwarding header is not. A network may be named only when every address in
it belongs to a trusted proxy. When a named proxy's report is missing or
cannot be read, an operation that needs the client address is refused rather
than counted as the proxy's; other requests are not affected.

Both addresses reached directly: set none of them.

HTTP behind a proxy at `192.0.2.30` that appends to `X-Forwarded-For`, gRPC
reached directly:

```sh
SID_EDGE_TRUSTED_PROXIES=192.0.2.30
```

HTTP behind a proxy at `192.0.2.10` that sends only `X-Real-IP`, gRPC behind
a proxy at `192.0.2.20`. A proxy reporting in `X-Real-IP` determines the
client address itself, replaces any value the client sent and removes
forwarding headers that contradict it:

```sh
SID_EDGE_TRUSTED_PROXIES=192.0.2.10
SID_EDGE_CLIENT_HEADER=x-real-ip
SID_GRPC_TRUSTED_PROXIES=192.0.2.20
```

The gRPC address reads the client from `X-Forwarded-For`: a proxy in front
of it appends the address it received the call from.

### Calls from other installations behind a proxy

Another SID installation reaches this one at its issuer's address, which is
the HTTP address (`SID_BIND`), over native gRPC. A proxy in front of it keeps
HTTP/2 up to the installation (without TLS on that hop: h2c) and leaves the
request path as it is. With HTTP/1.1 on that hop browsers still sign in, and
only the other installations' calls fail. In a Caddyfile:

```
sid.example.com {
	reverse_proxy h2c://127.0.0.1:8080
}
```

To check it from outside, with [buf](https://buf.build/docs/cli/) and the
proto files of this repository; the answer names your `SID_ISSUER`:

```sh
buf curl --protocol grpc --schema proto -d '{}' \
  https://sid.example.com/sid.v1.authn.OidcProviderService/GetProviderMetadata
```

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes,
not in a public issue.

## Funding

[Donate to Structured World](https://sw.foundation/donate?repo=structured-id%2Fsid)
to support open source development.

## License

AGPL-3.0-only, see [LICENSE](LICENSE). Copyright 2026 Dmitry Prudnikov, see [NOTICE](NOTICE). Each crate's `Cargo.toml` names its license: `sid-crypto` and `sid-keys` are Apache-2.0 primitives and carry their own license file.

> Proto definitions (`proto/`) are licensed separately under Apache 2.0 to allow unrestricted integration by third parties.

The images carry the IP to Country Lite database, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): [IP Geolocation by DB-IP](https://db-ip.com).

Contributions are accepted under the [Structured World Contributor License Agreement](https://sw.foundation/cla); see [CONTRIBUTING.md](CONTRIBUTING.md).
