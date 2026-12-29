import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { APP, startServers } from "../support/servers.ts";
import { Firefox } from "../support/webdriver.ts";

const ADDON_ID = "ssotrail@ujwalakrishna.github.io";
const UUID = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b";
const { version } = JSON.parse(
  readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
);
const ZIP = fileURLToPath(
  new URL(`../../release/ssotrail-firefox-${version}.zip`, import.meta.url),
);

async function waitFor(
  what: string,
  read: () => Promise<string>,
  wanted: RegExp,
): Promise<string> {
  let last = "";
  for (let i = 0; i < 100; i++) {
    last = await read();
    if (wanted.test(last)) return last;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail(`${what} never matched ${wanted}. Last value: ${last}`);
}

test("records a failed SAML login in Firefox", async () => {
  const stopServers = await startServers();
  let firefox: Firefox | undefined;
  try {
    firefox = await Firefox.launch({
      "extensions.webextensions.uuids": JSON.stringify({ [ADDON_ID]: UUID }),
    });
    const browser = firefox;
    await browser.installAddon(ZIP);

    // WebDriver cannot open the toolbar popup, so the popup page is loaded in a tab. It then
    // records that tab, and the login runs in it.
    await browser.openExtensionPage(`moz-extension://${UUID}/popup.html`);
    await waitFor(
      "popup",
      () => browser.text("#state"),
      /Open the sign-in page/,
    );
    await browser.click("#start");
    await waitFor("popup", () => browser.text("#state"), /^Recording/);

    await browser.goto(`${APP}/saml/login?case=audience`);
    await browser.click("button");
    await waitFor("address", () => browser.url(), /\/saml\/acs$/);
    await waitFor("page", () => browser.text("h1"), /Invalid SAML response/);

    await browser.newTab();
    await browser.openExtensionPage(`moz-extension://${UUID}/viewer.html`);
    const text = await waitFor(
      "viewer",
      () => browser.text("main"),
      /HTTP 403/,
    );
    assert.match(text, /The assertion is for a different app/);
    assert.match(text, /SAML login request/);
    assert.match(text, /MASKED-/);
    assert.doesNotMatch(text, /lovelace/);
  } finally {
    await firefox?.close();
    await stopServers();
  }
});
