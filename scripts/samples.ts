// Records examples/*.json with the real extension against the fake providers in test/support.
// Run it by hand with `npm run samples` when the trace format or the checks change, then build again.
import { writeFile } from "node:fs/promises";
import type { Page } from "playwright";
import type { Trace } from "../src/core/trace.ts";
import { createSession } from "../src/viewer/session.ts";
import { launchExtension } from "../test/support/chromium.ts";
import { APP, startServers } from "../test/support/servers.ts";

const stopServers = await startServers();
const extension = await launchExtension();

async function login(
  page: Page,
  protocol: string,
  name: string,
): Promise<void> {
  if (protocol === "saml") {
    await page.goto(`${APP}/saml/login?case=${name}`);
    await page.click("button");
    await page.waitForURL(/\/(saml\/acs|home)$/);
    return;
  }
  await page.goto(`${APP}/oidc/login?mode=${name}`);
  await page.waitForURL(/\/authorize\?/);
  await page.click("button");
  await page.waitForFunction(() =>
    /Signed in|failed/.test(
      document.getElementById("result")?.textContent ?? "",
    ),
  );
}

async function record(
  file: string,
  protocol: string,
  name: string,
): Promise<void> {
  const page = await extension.context.newPage();
  await page.goto(`${APP}/home`);
  await (await extension.openPopup(page)).click("#start");
  await page.waitForTimeout(500);
  await login(page, protocol, name);
  await page.waitForTimeout(500);
  const viewer = extension.context.waitForEvent("page");
  const popup = await extension.openPopup(page);
  await popup.click("#stop");
  await (await viewer).waitForSelector(".timeline");
  await popup.closed();
  const worker = await extension.worker();
  const stored = await worker.evaluate(() =>
    chrome.storage.session.get("trace"),
  );
  const { masked } = await createSession(stored.trace as Trace);
  const target = new URL(`../examples/${file}.json`, import.meta.url);
  await writeFile(target, `${JSON.stringify(masked, null, 2)}\n`);
  await (await viewer).close();
  await page.close();
}

try {
  await record("good-login", "saml", "good");
  await record("wrong-audience", "saml", "audience");
  await record("expired-certificate", "saml", "certificate");
  await record("overwritten-pkce", "oidc", "overwritten");
} finally {
  await extension.close();
  await stopServers();
}
