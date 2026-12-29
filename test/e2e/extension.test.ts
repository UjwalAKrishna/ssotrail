import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Page } from "playwright";
import type { Trace } from "../../src/core/trace.ts";
import { type Extension, launchExtension } from "../support/chromium.ts";
import { certificatePem } from "../support/saml.ts";
import { APP, startServers } from "../support/servers.ts";

const OFFLINE_VIEWER = pathToFileURL(
  fileURLToPath(new URL("../../dist/ssotrail-viewer.html", import.meta.url)),
).href;

let stopServers: () => Promise<void>;
let extension: Extension;
let page: Page;
let dir: string;

before(async () => {
  stopServers = await startServers();
  dir = await mkdtemp(path.join(tmpdir(), "ssotrail-e2e-"));
  extension = await launchExtension({ acceptDownloads: true });
});
after(async () => {
  await extension.close();
  await stopServers();
  await rm(dir, { recursive: true, force: true });
});
beforeEach(async () => {
  page = await extension.context.newPage();
  page.setDefaultTimeout(10_000);
});
afterEach(async () => {
  for (const p of extension.context.pages().slice(1)) await p.close();
  await (await extension.worker()).evaluate(() =>
    chrome.storage.session.clear(),
  );
});

async function record(url = `${APP}/home`): Promise<void> {
  await page.goto(url);
  const popup = await extension.openPopup(page);
  await popup.click("#start");
  await waitForPopup(popup, /^Recording/);
}

async function waitForPopup(
  popup: { text: (s: string) => Promise<string> },
  wanted: RegExp,
) {
  for (let i = 0; i < 50; i++) {
    if (wanted.test(await popup.text("#state"))) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail(`The popup never said ${wanted}`);
}

async function stop(): Promise<Page> {
  const opened = extension.context.waitForEvent("page");
  const popup = await extension.openPopup(page);
  await popup.click("#stop");
  const viewer = await opened;
  await popup.closed();
  await viewer.waitForSelector(".timeline, .start");
  return viewer;
}

async function samlLogin(name: string): Promise<void> {
  await page.goto(`${APP}/saml/login?case=${name}`);
  await page.click("button");
  await page.waitForURL(/\/(saml\/acs|home)$/);
}

async function oidcLogin(mode: string): Promise<void> {
  await page.goto(`${APP}/oidc/login?mode=${mode}`);
  await page.waitForURL(/\/authorize\?/);
  if (mode === "refused") return;
  await page.click("button");
  await page.waitForFunction(() =>
    /Signed in|failed/.test(
      document.getElementById("result")?.textContent ?? "",
    ),
  );
}

async function storedTrace(): Promise<Trace | undefined> {
  const worker = await extension.worker();
  const stored = await worker.evaluate(() =>
    chrome.storage.session.get("trace"),
  );
  return stored.trace as Trace | undefined;
}

const titles = (viewer: Page) =>
  viewer.locator(".finding h3").allTextContents();

async function save(
  viewer: Page,
  options: { unmasked?: boolean } = {},
): Promise<string> {
  await viewer.click("#export");
  if (options.unmasked) await viewer.check("#unmasked");
  const download = viewer.waitForEvent("download");
  await viewer.click("#export-go");
  const file = path.join(dir, (await download).suggestedFilename());
  await (await download).saveAs(file);
  return file;
}

test("records a failed SAML login, explains it and exports it without secrets", async () => {
  await record();
  await samlLogin("audience");
  const viewer = await stop();

  assert.ok(
    (await titles(viewer)).includes("The assertion is for a different app"),
  );
  const text = await viewer.innerText("body");
  assert.doesNotMatch(
    text,
    /ada\.lovelace|Hush Projects/,
    "secrets are masked on screen",
  );
  await viewer.check("#secrets");
  assert.match(await viewer.innerText("body"), /ada\.lovelace@corp\.test/);

  const stored = JSON.stringify(await storedTrace());
  assert.doesNotMatch(stored, /hunter2/, "typed passwords are not recorded");
  assert.doesNotMatch(stored, /cookie-value/, "cookies are not recorded");

  const file = await save(viewer);
  const json = (await readFile(file, "utf8")).replace(
    /<ds:X509Certificate>[^<]+/g,
    "",
  );
  assert.doesNotMatch(json, /lovelace|hush|aHVzaC|hunter2|\/reports/i);

  const offline = await extension.context.newPage();
  await offline.goto(OFFLINE_VIEWER);
  await offline.setInputFiles("#file", file);
  await offline.waitForSelector(".timeline");
  assert.deepEqual(await titles(offline), await titles(viewer));
  assert.match(await offline.innerText("#name"), /masked file/);
  assert.equal(await offline.locator("#secrets").isVisible(), false);
});

test("an unmasked export needs a tick and says so in its name", async () => {
  await record();
  await samlLogin("good");
  const viewer = await stop();
  assert.match(await viewer.innerText(".verdict"), /No problems found/);
  const file = await save(viewer, { unmasked: true });
  assert.match(path.basename(file), /-UNMASKED\.json$/);
  assert.match(await readFile(file, "utf8"), /"SAMLResponse"/);
});

test("explains a certificate that expired and one that is not the expected one", async () => {
  await record();
  await samlLogin("certificate");
  const viewer = await stop();
  assert.ok(
    (await titles(viewer)).includes("The signing certificate has expired"),
  );
  const pem = certificatePem("current");
  await viewer.click("text=Compare with the certificate your app trusts");
  await viewer.fill("#certificate", pem);
  await viewer.click("#certificate-check");
  await viewer.waitForSelector(
    "text=The response was signed with a different certificate",
  );
  await viewer.fill("#certificate", "nonsense");
  await viewer.click("#certificate-check");
  await viewer.waitForSelector("#message:not([hidden])");
});

test("checks the signature, also against a certificate loaded from a file", async () => {
  await record();
  await samlLogin("good");
  const viewer = await stop();
  const signature = viewer.locator(".finding", {
    hasText: "The signature on the assertion is valid",
  });
  assert.match(
    (await signature.locator("p").textContent()) ?? "",
    /does not show who signed it/,
  );
  await viewer.click("text=Compare with the certificate your app trusts");
  const metadata = path.join(dir, "metadata.xml");
  const body = certificatePem("current").replace(/-----[^-]+-----/g, "");
  await writeFile(
    metadata,
    `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${body}</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>`,
  );
  const chooser = viewer.waitForEvent("filechooser");
  await viewer.click("#certificate-load");
  await (await chooser).setFiles(metadata);
  await viewer
    .locator(".finding", {
      hasText: "was made with the certificate you expect",
    })
    .waitFor({ state: "attached" });
});

test("explains a response that was changed after signing", async () => {
  await record();
  await samlLogin("rewritten");
  const viewer = await stop();
  assert.ok(
    (await titles(viewer)).includes(
      "The content of the assertion was changed after signing",
    ),
  );
});

test("records an OpenID Connect login with a fragment and a token request", async () => {
  await record();
  await oidcLogin("hybrid");
  const viewer = await stop();
  assert.match(await viewer.innerText(".verdict"), /No problems found/);
  const passed = await viewer.locator(".finding h3").allTextContents();
  for (const title of ["State matches", "Nonce matches", "PKCE is used"]) {
    assert.ok(passed.includes(title), title);
  }
  const steps = await viewer
    .locator(".step:not(.is-page) .title")
    .allTextContents();
  assert.deepEqual(steps, [
    "OIDCOpenID Connect login request",
    "OIDCCallback to the app",
    "OIDCToken request from the browser",
  ]);
});

test("explains a refused redirect_uri", async () => {
  await record();
  await oidcLogin("refused");
  const viewer = await stop();
  assert.ok(
    (await titles(viewer)).includes(
      "The provider refused the login request with HTTP 400",
    ),
  );
});

test("explains a PKCE verifier that was overwritten", async () => {
  await record();
  await oidcLogin("overwritten");
  const viewer = await stop();
  const found = await titles(viewer);
  assert.ok(found.includes("The PKCE verifier does not fit the challenge"));
  assert.ok(found.includes("The token request failed with HTTP 400"));
});

test("follows a login into a new window but ignores other tabs", async () => {
  await record(`${APP}/oidc/popup`);
  const other = await extension.context.newPage();
  await other.goto(`${APP}/home?private=tab`);
  const opened = page.waitForEvent("popup");
  await page.click("button");
  const login = await opened;
  await login.waitForURL(/\/authorize\?/);
  await login.click("button");
  await login.waitForFunction(
    () => document.getElementById("result")?.textContent === "Signed in",
  );
  await stop();
  const urls = (await storedTrace())?.events.map((e) => e.url) ?? [];
  assert.match(
    urls[0] ?? "",
    /\/oidc\/login\?mode=code$/,
    "the first request of the new window",
  );
  assert.ok(urls.some((u) => u.includes("/token")));
  assert.ok(!urls.some((u) => u.includes("private=tab")));
});

test("keeps recording after the browser stopped the service worker", async () => {
  await record();
  await page.goto(`${APP}/saml/login?case=good`);
  const cdp = await extension.context.newCDPSession(page);
  const worker = async () =>
    (await cdp.send("Target.getTargets")).targetInfos.find(
      (t) => t.type === "service_worker",
    );
  const target = await worker();
  assert.ok(target);
  await cdp.send("Target.closeTarget", { targetId: target.targetId });
  for (let i = 0; i < 50 && (await worker()); i++)
    await page.waitForTimeout(100);
  assert.equal(await worker(), undefined, "the worker is gone");

  await page.click("button");
  await page.waitForURL(/\/home$/);
  const viewer = await stop();
  assert.match(await viewer.innerText(".verdict"), /No problems found/);
});

test("records nothing before the start and after the stop", async () => {
  await samlLogin("good");
  assert.equal(await storedTrace(), undefined);
  await record();
  await samlLogin("good");
  await stop();
  const count = (await storedTrace())?.events.length;
  await page.bringToFront();
  await samlLogin("good");
  await page.waitForTimeout(500);
  assert.equal((await storedTrace())?.events.length, count);
});

test("compares a good login with a bad one", async () => {
  await record();
  await samlLogin("good");
  const goodFile = await save(await stop());
  await record();
  await samlLogin("clock");
  const viewer = await stop();
  assert.ok((await titles(viewer)).includes("The assertion is not valid yet"));

  await viewer.click("#compare");
  await viewer.setInputFiles("#file", goodFile);
  await viewer.waitForSelector(".compare");
  assert.match(
    await viewer.innerText(".compare"),
    /Findings only in this trace/,
  );
  assert.ok((await titles(viewer)).includes("The assertion is not valid yet"));
  await viewer.click("#close-compare");
  await viewer.waitForSelector(".timeline");
});

test("the viewer cannot reach the network", async () => {
  await record();
  await samlLogin("good");
  const viewer = await stop();
  const offline = await extension.context.newPage();
  await offline.goto(OFFLINE_VIEWER);
  for (const target of [viewer, offline]) {
    const reached = await target.evaluate(
      (url) =>
        fetch(url, { mode: "no-cors" }).then(
          () => true,
          () => false,
        ),
      `${APP}/home`,
    );
    assert.equal(reached, false);
  }
});

test("text in a trace file never becomes markup", async () => {
  const attack = `<img src=x onerror="document.title='owned'">`;
  const file = path.join(dir, "attack.json");
  const trace = {
    format: "ssotrail-trace",
    version: 1,
    id: attack,
    name: attack,
    startedAt: null,
    endedAt: null,
    masked: true,
    truncated: false,
    events: [
      {
        seq: 1,
        t: null,
        method: attack,
        url: `https://a.test/?client_id=${attack}&response_type=${attack}`,
        type: "page",
        params: [{ name: attack, value: attack }],
        otherFields: [attack],
      },
    ],
    findings: [
      {
        id: "x",
        severity: "problem",
        title: attack,
        detail: attack,
        events: [1],
      },
    ],
  };
  await writeFile(file, JSON.stringify(trace));
  await page.goto(OFFLINE_VIEWER);
  await page.setInputFiles("#file", file);
  await page.waitForSelector(".timeline");
  assert.equal(await page.locator("img").count(), 0);
  assert.equal(await page.title(), "ssotrail viewer");

  const broken = path.join(dir, "broken.json");
  await writeFile(broken, "not json");
  await page.setInputFiles("#file", broken);
  await page.waitForSelector("text=This file is not JSON.");
});

test("the offline viewer opens its samples", async () => {
  await page.goto(OFFLINE_VIEWER);
  await page.click("#sample");
  assert.ok(
    (await titles(page)).includes("The assertion is for a different app"),
  );
  await page.reload();
  await page.click("#sample-compare");
  const different = await page
    .locator(".compare .different th")
    .allTextContents();
  assert.deepEqual(different, ["HTTP status", "Audience"]);
});
