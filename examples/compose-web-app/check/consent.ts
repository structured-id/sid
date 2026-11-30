// The installation's consent page in a real browser, on the stand walk.ts
// starts: what the application and the holder see when the holder denies,
// reloads the page, opens the same request in a second tab, or goes back
// after deciding. Each scenario signs in a new account, so a decision is
// certainly needed, and fails when the consent page does not appear. The
// decision buttons are found by their accessible names and operated from the
// keyboard.
import type { Browser, Page } from "playwright";

export interface Stand {
  browser: Browser;
  /** The application's public address. */
  app: string;
  expect(what: string, got: unknown, wanted: unknown): void;
  account(name: string): { login: string; password: string };
  /** Registers `who` at the installation, in `page`'s browser. */
  register(page: Page, who: { login: string; password: string }): Promise<void>;
  /** What the application logged so far. */
  applicationLog(): string;
}

const decision = (page: Page, name: "Allow" | "Deny") =>
  page.getByRole("button", { name, exact: true });

/**
 * Starts the application's sign-in in `page` and stops on the consent page.
 * A sign-in that reaches the application without it is a failure here: the
 * account is new, so nothing was decided for it.
 */
async function toConsent(stand: Stand, page: Page): Promise<string> {
  await page.goto(`${stand.app}/`, { waitUntil: "networkidle" });
  await page.locator('[data-test="sign-in"]').click();
  const first = await Promise.race([
    decision(page, "Allow")
      .waitFor({ timeout: 60_000 })
      .then(() => "consent" as const),
    page
      .waitForURL(`${stand.app}/`, { timeout: 60_000 })
      .then(() => "application" as const),
  ]);
  if (first !== "consent") {
    throw new Error("a new account reached the application without the consent page");
  }
  await decision(page, "Deny").waitFor({ timeout: 10_000 });
  return page.url();
}

/** Moves the focus with Tab until it is on the button `name`, then presses Enter. */
async function decideByKeyboard(page: Page, name: "Allow" | "Deny"): Promise<void> {
  const button = decision(page, name);
  for (let pressed = 0; pressed < 40; pressed += 1) {
    if (await button.evaluate((element) => element === document.activeElement)) {
      await page.keyboard.press("Enter");
      return;
    }
    await page.keyboard.press("Tab");
  }
  throw new Error(`the ${name} button is not reached from the keyboard`);
}

async function signedIn(stand: Stand, page: Page): Promise<boolean> {
  await page.goto(`${stand.app}/`, { waitUntil: "networkidle" });
  return (await page.locator('[data-test="signed-in"]').count()) === 1;
}

/** A new account in a browser of its own, registered at the installation. */
async function newcomer(stand: Stand, name: string): Promise<Page> {
  const page = await (await stand.browser.newContext()).newPage();
  await stand.register(page, stand.account(name));
  return page;
}

async function denial(stand: Stand): Promise<void> {
  const page = await newcomer(stand, "denies");
  await toConsent(stand, page);
  await decideByKeyboard(page, "Deny");
  await page.waitForURL((url) => url.href.startsWith(`${stand.app}/callback`), {
    timeout: 60_000,
  });
  const answer = new URL(page.url());
  stand.expect(
    "the application's callback after Deny",
    answer.searchParams.get("error"),
    "access_denied",
  );
  stand.expect("a code after Deny", answer.searchParams.has("code"), false);
  stand.expect(
    "what the application tells after Deny",
    (await page.locator("main p").first().innerText()).trim(),
    "The sign-in could not be completed.",
  );
  stand.expect("an application session after Deny", await signedIn(stand, page), false);
  stand.expect(
    "the application logged the refusal",
    stand.applicationLog().includes("sign-in refused: access_denied"),
    true,
  );
}

async function reloadThenBack(stand: Stand): Promise<void> {
  const page = await newcomer(stand, "reloads");
  const review = await toConsent(stand, page);
  await page.reload({ waitUntil: "networkidle" });
  await decision(page, "Allow").waitFor({ timeout: 60_000 });
  stand.expect("the request reviewed after a reload", page.url(), review);
  await decideByKeyboard(page, "Allow");
  await page.waitForURL(`${stand.app}/`, { timeout: 60_000 });
  stand.expect("signed in after one approval", await signedIn(stand, page), true);

  // The decided request's own page again (history, a restored tab): it says
  // the request is completed, offers no decision, and the application's
  // session is the one already made.
  await page.goto(review, { waitUntil: "networkidle" });
  await toldCompleted(stand, page, "the decided request's page");
  stand.expect("still signed in after returning to it", await signedIn(stand, page), true);
}

/** The text a page shows, shortened: what the holder is told. */
async function shown(page: Page): Promise<string> {
  const text = (await page.locator("body").innerText()).replace(/\s+/g, " ").trim();
  return text.length > 240 ? `${text.slice(0, 240)}...` : text;
}

/**
 * `page` tells its holder the request is completed and offers no decision:
 * never a refusal about consent, an empty page or the review with buttons
 * that do nothing.
 */
async function toldCompleted(stand: Stand, page: Page, where: string): Promise<void> {
  const statement = page.locator('[data-test="consent-finished"]');
  const told = await statement
    .waitFor({ timeout: 30_000 })
    .then(() => statement.innerText())
    .catch(() => undefined);
  if (told === undefined) {
    throw new Error(`${where} does not say the request is finished; it shows: ${await shown(page)}`);
  }
  stand.expect(`${where} says the request is completed`, told.includes("already completed"), true);
  stand.expect(`${where} offers a decision`, await decision(page, "Allow").count(), 0);
}

async function secondTab(stand: Stand): Promise<void> {
  const first = await newcomer(stand, "two-tabs");
  const review = await toConsent(stand, first);
  const second = await first.context().newPage();
  await second.goto(review, { waitUntil: "networkidle" });
  await decision(second, "Allow").waitFor({ timeout: 60_000 });

  await decideByKeyboard(first, "Allow");
  await first.waitForURL(`${stand.app}/`, { timeout: 60_000 });
  stand.expect("signed in from the first tab", await signedIn(stand, first), true);

  // The other tab still shows the request it loaded: its approval decides
  // nothing more, and it is told the request is completed.
  await decision(second, "Allow").click();
  await toldCompleted(stand, second, "the second tab");
  stand.expect("the session after the second tab", await signedIn(stand, first), true);
}

/** Every consent scenario, each with an account of its own. */
export async function consentScenarios(stand: Stand): Promise<void> {
  await denial(stand);
  await reloadThenBack(stand);
  await secondTab(stand);
}
