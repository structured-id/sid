// The installation's browser session at its authorization endpoint, in a real
// browser, on the stand walk.ts starts: a silent request answers from an
// existing session or says which interaction it needs, a request for a fresh
// sign-in asks for the password again and then completes the same request,
// and requests the installation must refuse never reach the application.
// The authorization requests are built here from the application's
// registration; their answers are read from the callback address the browser
// reaches, before the application handles them.
import { createHash, randomBytes } from "node:crypto";
import type { Browser, Page } from "playwright";

export interface SsoStand {
  browser: Browser;
  /** The installation's issuer. */
  sid: string;
  /** The application's public address; its callback is `${app}/callback`. */
  app: string;
  clientId: string;
  /** A browser with a session at the installation and the application allowed. */
  owner: Page;
  ownerAccount: { login: string; password: string };
  expect(what: string, got: unknown, wanted: unknown): void;
  account(name: string): { login: string; password: string };
  register(page: Page, who: { login: string; password: string }): Promise<void>;
  /**
   * Registers another application named `name`, with the same callback, in
   * the administrator's console; its client id.
   */
  registerApplication(name: string): Promise<string>;
}

interface Endpoints {
  authorization: string;
  endSession: string;
}

async function endpoints(sid: string): Promise<Endpoints> {
  const metadata = (await (
    await fetch(`${sid}/.well-known/openid-configuration`)
  ).json()) as { authorization_endpoint: string; end_session_endpoint: string };
  return {
    authorization: metadata.authorization_endpoint,
    endSession: metadata.end_session_endpoint,
  };
}

/** An authorization request of the application, with its own state. */
function request(
  stand: SsoStand,
  at: Endpoints,
  extra: Record<string, string> = {},
): { url: string; state: string } {
  const state = randomBytes(16).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const url = new URL(at.authorization);
  const params = {
    response_type: "code",
    client_id: stand.clientId,
    redirect_uri: `${stand.app}/callback`,
    scope: "openid",
    state,
    nonce: randomBytes(16).toString("base64url"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    ...extra,
  };
  for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);
  return { url: url.toString(), state };
}

/** Opens `url` in `page` and returns the callback address it reaches. */
async function answer(stand: SsoStand, page: Page, url: string): Promise<URL> {
  const reached = page.waitForURL(
    (address) => address.href.startsWith(`${stand.app}/callback`),
    { timeout: 60_000 },
  );
  await page.goto(url);
  await reached;
  return new URL(page.url());
}

async function silentFromTheSession(stand: SsoStand, at: Endpoints): Promise<void> {
  const silent = request(stand, at, { prompt: "none" });
  const got = await answer(stand, stand.owner, silent.url);
  stand.expect("a silent request with a session is refused", got.searchParams.get("error"), null);
  stand.expect("a silent request with a session gets a code", got.searchParams.has("code"), true);
  stand.expect("its state", got.searchParams.get("state"), silent.state);
}

async function silentWithoutASession(stand: SsoStand, at: Endpoints): Promise<void> {
  const page = await (await stand.browser.newContext()).newPage();
  const silent = request(stand, at, { prompt: "none" });
  const got = await answer(stand, page, silent.url);
  stand.expect("a silent request with no session", got.searchParams.get("error"), "login_required");
  stand.expect("a code with no session", got.searchParams.has("code"), false);
  stand.expect("its state", got.searchParams.get("state"), silent.state);
  await page.context().close();
}

async function silentWithoutConsent(stand: SsoStand, at: Endpoints): Promise<void> {
  const page = await (await stand.browser.newContext()).newPage();
  await stand.register(page, stand.account("silent"));
  const silent = request(stand, at, { prompt: "none" });
  const got = await answer(stand, page, silent.url);
  stand.expect(
    "a silent request of an account that decided nothing",
    got.searchParams.get("error"),
    "consent_required",
  );
  stand.expect("a code without consent", got.searchParams.has("code"), false);
  await page.context().close();
}

/**
 * `prompt=login` with a live session: the sign-in page asks for the password,
 * and the same request then completes with no second decision.
 */
async function freshSignIn(stand: SsoStand, at: Endpoints): Promise<void> {
  const page = stand.owner;
  const fresh = request(stand, at, { prompt: "login" });
  await page.goto(fresh.url, { waitUntil: "networkidle" });
  await page.waitForURL((url) => url.pathname === "/account/login", { timeout: 30_000 });
  stand.expect("prompt=login shows the sign-in page", new URL(page.url()).pathname, "/account/login");
  const reached = page.waitForURL(
    (address) => address.href.startsWith(`${stand.app}/callback`),
    { timeout: 120_000 },
  );
  await page.getByLabel("Login").fill(stand.ownerAccount.login);
  await page.getByLabel("Password", { exact: true }).fill(stand.ownerAccount.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await reached;
  const got = new URL(page.url());
  stand.expect("the request completes after the fresh sign-in", got.searchParams.has("code"), true);
  stand.expect("the completed request's state", got.searchParams.get("state"), fresh.state);
}

/**
 * Step-up during authorization: an account signed in with its password adds
 * a passkey, so its next authorization needs more than that password. The
 * sign-in page offers the passkey, and the same request completes without
 * the password; the session from before the step-up still cannot complete a
 * request on its own. Then, with no session left, the passkey the sign-in
 * page offers by itself completes a request with no action, and, once more
 * signed out and with that offer unanswered, the login typed on the page and
 * its passkey complete another.
 */
async function stepUp(stand: SsoStand, at: Endpoints): Promise<void> {
  const context = await stand.browser.newContext();
  const page = await context.newPage();
  // A platform authenticator that approves every ceremony by itself until
  // told to leave them unanswered.
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const who = stand.account("step-up");
  await stand.register(page, who);

  // The application allowed once, with the password session.
  const first = request(stand, at);
  const reached = page.waitForURL(
    (address) => address.href.startsWith(`${stand.app}/callback`),
    { timeout: 60_000 },
  );
  await page.goto(first.url);
  const allow = page.getByRole("button", { name: "Allow", exact: true });
  await Promise.race([allow.waitFor({ timeout: 60_000 }).then(() => allow.click()), reached]);
  await reached;
  stand.expect("the password session gets a code", new URL(page.url()).searchParams.has("code"), true);
  const before = await context.cookies(stand.sid);

  // A passkey added from the account's own page.
  await page.goto(`${stand.sid}/account/security`, { waitUntil: "networkidle" });
  const add = page.locator('[data-test="add-passkey"]');
  // The account pages are an application of the installation: a new account
  // allows it once, as any other.
  const allowAccount = page.getByRole("button", { name: "Allow", exact: true });
  if (await Promise.race([
    allowAccount.waitFor({ timeout: 30_000 }).then(() => true, () => false),
    add.waitFor({ timeout: 30_000 }).then(() => false, () => false),
  ])) {
    // The email it asks for is a choice the account makes before allowing.
    const share = page.getByText("Share once", { exact: true });
    if (await share.isVisible()) await share.click();
    await allowAccount.click();
  }
  if (!(await add.waitFor({ timeout: 30_000 }).then(() => true, () => false))) {
    throw new Error(
      `no passkey button at ${page.url()}: ${(await page.locator("body").innerText()).slice(0, 600)}`,
    );
  }
  await add.click();
  await page.getByText("Passkey added").waitFor({ timeout: 60_000 });

  // The next request asks for the passkey and completes itself.
  const raised = request(stand, at);
  await page.goto(raised.url);
  await page.waitForURL((url) => url.pathname === "/account/login/step-up", { timeout: 60_000 });
  const completed = page.waitForURL(
    (address) => address.href.startsWith(`${stand.app}/callback`),
    { timeout: 120_000 },
  );
  await page.getByText("Passkey or security key", { exact: true }).click();
  await completed;
  const got = new URL(page.url());
  stand.expect("the request completes after the step-up", got.searchParams.has("code"), true);
  stand.expect("the stepped-up request's state", got.searchParams.get("state"), raised.state);
  stand.expect("the password asked again", page.url().includes("/account/login?"), false);

  // The session from before the step-up, in another browser.
  const stale = await stand.browser.newContext();
  await stale.addCookies(before);
  const old = await stale.newPage();
  const again = request(stand, at);
  await old.goto(again.url, { waitUntil: "networkidle" });
  await old.waitForURL((url) => url.pathname.startsWith("/account/login"), { timeout: 60_000 });
  stand.expect(
    "the session before the step-up completes a request",
    old.url().startsWith(`${stand.app}/callback`),
    false,
  );
  await stale.close();

  // No session: the page offers the passkey itself, and nothing is clicked.
  await context.clearCookies();
  const offered = request(stand, at);
  await page.goto(offered.url);
  // The page still showed the previous request's callback: this one is told
  // by its state.
  await page.waitForURL(
    (address) =>
      address.href.startsWith(`${stand.app}/callback`) &&
      address.searchParams.get("state") === offered.state,
    { timeout: 60_000 },
  );
  const byOffer = new URL(page.url());
  stand.expect("the offered passkey completes the request", byOffer.searchParams.has("code"), true);

  // No session again, and the page's offer stays unanswered, as when the
  // suggestion is ignored: the login named in the form, then its passkey.
  await context.clearCookies();
  const confirms = (enabled: boolean) =>
    cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled });
  await confirms(false);
  const named = request(stand, at);
  await page.goto(named.url, { waitUntil: "networkidle" });
  await page.waitForURL((url) => url.pathname === "/account/login", { timeout: 60_000 });
  const signedIn = page.waitForURL(
    (address) => address.href.startsWith(`${stand.app}/callback`),
    { timeout: 120_000 },
  );
  await page.getByLabel("Login").fill(who.login);
  // The authenticator confirms again only once the ceremony for this login has
  // begun: the page withdraws its own offer before it, so nothing else can be
  // what signs in. A gRPC-Web message is sent as it is or in base64.
  let forLogin = false;
  await page.route("**/WebAuthnAuthenticationStart", async (route) => {
    const body = route.request().postDataBuffer() ?? Buffer.alloc(0);
    const sent = [body, Buffer.from(body.toString("latin1"), "base64")];
    if (sent.some((message) => message.includes(who.login))) {
      forLogin = true;
      await confirms(true);
    }
    await route.continue();
  });
  await page.locator('[data-test="passkey"]').click();
  await signedIn;
  stand.expect("the ceremony is for the login typed", forLogin, true);
  const byName = new URL(page.url());
  stand.expect("the named passkey sign-in completes the request", byName.searchParams.has("code"), true);
  stand.expect("the named sign-in's state", byName.searchParams.get("state"), named.state);
  await context.close();
}

/** The session cookie is out of the page's reach and no token is kept in it. */
async function nothingForScripts(stand: SsoStand): Promise<void> {
  const page = stand.owner;
  await page.goto(`${stand.sid}/account/`, { waitUntil: "networkidle" });
  const session = (await page.context().cookies(stand.sid)).filter((cookie) =>
    cookie.name.includes("sid_session"),
  );
  stand.expect("the installation's session cookies", session.length > 0, true);
  for (const cookie of session) {
    stand.expect(`${cookie.name} is HttpOnly`, cookie.httpOnly, true);
    stand.expect(`${cookie.name} SameSite`, cookie.sameSite, "Lax");
    stand.expect(`${cookie.name} has a domain`, cookie.domain.startsWith("."), false);
  }
  const visible = await page.evaluate(() => ({
    cookies: document.cookie,
    stored: [localStorage, sessionStorage].flatMap((store) =>
      Object.keys(store).map((key) => store.getItem(key) ?? ""),
    ),
  }));
  stand.expect("a session cookie readable by the page", visible.cookies.includes("sid_session"), false);
  stand.expect(
    "a token kept in the page's storage",
    visible.stored.some((value) => /eyJ[A-Za-z0-9_-]{8,}\./.test(value)),
    false,
  );
}

/** The sign-in page is not framable and runs under a content policy. */
async function pageProtection(stand: SsoStand): Promise<void> {
  const response = await fetch(`${stand.sid}/account/login`);
  const policy = response.headers.get("content-security-policy") ?? "";
  stand.expect("the sign-in page has a content security policy", policy.length > 0, true);
  const framing =
    /frame-ancestors\s+'none'/.test(policy) ||
    (response.headers.get("x-frame-options") ?? "").toUpperCase() === "DENY";
  stand.expect("the sign-in page refuses framing", framing, true);
}

/** Markup that would run or add an element if a page rendered it as HTML. */
const HOSTILE = `<img src=x onerror="window.__sidXss=1">`;

/** Whether `page` shows `HOSTILE` as text and nothing of it ran or rendered. */
async function inert(stand: SsoStand, page: Page, where: string): Promise<void> {
  const seen = await page.evaluate(
    (text) => ({
      ran: (window as unknown as { __sidXss?: number }).__sidXss === 1,
      injected: document.querySelectorAll('img[src="x"]').length,
      shown: document.body.innerText.includes(text),
    }),
    HOSTILE,
  );
  stand.expect(`${where}: the hostile name ran`, seen.ran, false);
  stand.expect(`${where}: the hostile name added an element`, seen.injected, 0);
  stand.expect(`${where}: the hostile name shown as text`, seen.shown, true);
}

/**
 * An application whose registered name is markup: the sign-in and consent
 * pages show the name as text and run none of it, and a continuation that is
 * a script URL is not followed after sign-in.
 */
async function hostileInput(stand: SsoStand, at: Endpoints): Promise<void> {
  const hostile = await stand.registerApplication(HOSTILE);
  const forHostile = { ...stand, clientId: hostile };
  const dialogs: string[] = [];

  const signedOut = await (await stand.browser.newContext()).newPage();
  signedOut.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  await signedOut.goto(request(forHostile, at).url, { waitUntil: "networkidle" });
  await signedOut.waitForURL((url) => url.pathname.startsWith("/account/login"), {
    timeout: 60_000,
  });
  await signedOut.getByLabel("Password", { exact: true }).waitFor({ timeout: 60_000 });
  await inert(stand, signedOut, "the sign-in page");

  const signedIn = await (await stand.browser.newContext()).newPage();
  signedIn.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  await stand.register(signedIn, stand.account("hostile"));
  await signedIn.goto(request(forHostile, at).url, { waitUntil: "networkidle" });
  await signedIn
    .getByRole("button", { name: "Allow", exact: true })
    .waitFor({ timeout: 60_000 });
  await inert(stand, signedIn, "the consent page");
  await signedIn.context().close();

  await signedOut.goto(
    `${stand.sid}/account/login?rd=${encodeURIComponent("javascript:window.__sidXss=1")}`,
    { waitUntil: "networkidle" },
  );
  // The page may refuse such a continuation before offering a sign-in; when
  // it offers one, the sign-in must not follow the script URL either.
  const offered = (await signedOut.getByLabel("Login").count()) > 0;
  console.log(`a script continuation is offered a sign-in: ${offered}`);
  if (offered) {
    await signedOut.getByLabel("Login").fill(stand.ownerAccount.login);
    await signedOut.getByLabel("Password", { exact: true }).fill(stand.ownerAccount.password);
    await signedOut.getByRole("button", { name: "Sign in", exact: true }).click();
    await signedOut.waitForURL((url) => url.pathname !== "/account/login", {
      timeout: 120_000,
    });
    await signedOut.waitForLoadState("networkidle");
  }
  stand.expect(
    "a script continuation after sign-in leaves the installation",
    new URL(signedOut.url()).origin,
    new URL(stand.sid).origin,
  );
  stand.expect(
    "a script continuation ran",
    await signedOut.evaluate(
      () => (window as unknown as { __sidXss?: number }).__sidXss === 1,
    ),
    false,
  );
  await signedOut.context().close();
  stand.expect(`dialogs opened by hostile input (${dialogs.join(" | ")})`, dialogs.length, 0);
}

/** Requests the installation refuses stay on its pages. */
async function refusals(stand: SsoStand, at: Endpoints): Promise<void> {
  const page = stand.owner;
  const foreign = request(stand, at, { redirect_uri: "https://evil.example.com/callback" });
  await page.goto(foreign.url, { waitUntil: "networkidle" });
  stand.expect(
    "an unregistered redirect URI stays at the installation",
    new URL(page.url()).origin === new URL(stand.sid).origin,
    true,
  );

  const forged = new URL(at.authorization);
  forged.searchParams.set("client_id", stand.clientId);
  forged.searchParams.set("request_uri", `urn:ietf:params:oauth:request_uri:${randomBytes(16).toString("base64url")}`);
  await page.goto(forged.toString(), { waitUntil: "networkidle" });
  stand.expect(
    "a forged continuation reaches the application",
    page.url().startsWith(`${stand.app}/callback`),
    false,
  );
}

/**
 * An end-session request with no ID token hint asks the browser to confirm
 * and ends nothing by itself.
 */
async function unsolicitedLogout(stand: SsoStand, at: Endpoints): Promise<void> {
  const page = stand.owner;
  await page.goto(at.endSession, { waitUntil: "networkidle" });
  stand.expect(
    "an unsolicited end-session stays at the installation",
    new URL(page.url()).origin === new URL(stand.sid).origin,
    true,
  );
  const silent = request(stand, at, { prompt: "none" });
  const got = await answer(stand, page, silent.url);
  stand.expect(
    "the session after an unconfirmed end-session",
    got.searchParams.has("code"),
    true,
  );
}

/** A JSON Web Token's shape: base64url header and payload, dot-separated. */
const JWT = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\./;

/**
 * Watches one page of the installation for as long as the walk uses it:
 * what it logs and the JSON the installation answers it may carry no token,
 * its enforced content security policy is never violated, and the password
 * client proves in a worker under that policy. The returned check also
 * requires that the installation's pages registered no service worker and
 * kept no cache. Start it before the page's first navigation.
 */
export function watchPage(
  page: Page,
  sid: string,
  expect: SsoStand["expect"],
): () => Promise<void> {
  const logged: string[] = [];
  const answered: string[] = [];
  const violations: string[] = [];
  const reads: Promise<void>[] = [];
  let workers = 0;
  const origin = new URL(sid).origin;
  page.on("worker", (worker) => {
    if (new URL(worker.url()).origin === origin) workers += 1;
  });
  page.on("console", (message) => {
    const text = message.text();
    if (JWT.test(text)) logged.push(text.slice(0, 80));
    const own = page.url().startsWith(`${origin}/`);
    if (own && text.includes("Content Security Policy")) violations.push(text.slice(0, 160));
  });
  page.on("response", (response) => {
    const json = (response.headers()["content-type"] ?? "").includes("json");
    if (!json || new URL(response.url()).origin !== origin) return;
    reads.push(
      response.text().then(
        (body) => {
          if (JWT.test(body)) answered.push(new URL(response.url()).pathname);
        },
        () => undefined, // a body the page navigated away from
      ),
    );
  });
  return async () => {
    await Promise.all(reads);
    expect(`a token in the page's log (${logged.join(" | ")})`, logged.length, 0);
    expect(
      `a token in the installation's JSON to the page (${answered.join(", ")})`,
      answered.length,
      0,
    );
    expect(
      `content security policy violations (${violations.join(" | ")})`,
      violations.length,
      0,
    );
    expect("the password client proved in a worker", workers > 0, true);
    await page.goto(`${sid}/account/`, { waitUntil: "networkidle" });
    const kept = await page.evaluate(async () => ({
      workers: (await navigator.serviceWorker?.getRegistrations())?.length ?? 0,
      caches: (await caches.keys()).length,
    }));
    expect("service workers registered by the installation", kept.workers, 0);
    expect("caches kept by the installation's pages", kept.caches, 0);
  };
}

/** Every browser-session scenario, in an order that keeps the owner signed in. */
export async function ssoScenarios(stand: SsoStand): Promise<void> {
  const at = await endpoints(stand.sid);
  await silentFromTheSession(stand, at);
  await silentWithoutASession(stand, at);
  await silentWithoutConsent(stand, at);
  await nothingForScripts(stand);
  await pageProtection(stand);
  await hostileInput(stand, at);
  await refusals(stand, at);
  await unsolicitedLogout(stand, at);
  await freshSignIn(stand, at);
  await stepUp(stand, at);
}
