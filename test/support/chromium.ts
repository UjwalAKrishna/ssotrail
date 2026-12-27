import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  type BrowserContext,
  chromium,
  type Page,
  type Worker,
} from "playwright";

/** The toolbar popup. Playwright does not expose it as a page, so it is driven over CDP. */
export interface Popup {
  text: (selector: string) => Promise<string>;
  click: (selector: string) => Promise<void>;
  /** Reads the state again, as closing and opening the popup does. */
  reload: () => Promise<void>;
  /** A PNG of the popup, base64 encoded, with its size in CSS pixels. */
  screenshot: (
    scale: number,
  ) => Promise<{ png: string; width: number; height: number }>;
  /** Resolves when the popup has closed itself. */
  closed: () => Promise<void>;
}

export interface Extension {
  context: BrowserContext;
  worker: () => Promise<Worker>;
  id: string;
  openPopup: (page: Page) => Promise<Popup>;
  close: () => Promise<void>;
}

type LaunchOptions = Parameters<typeof chromium.launchPersistentContext>[1];

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Opens the popup, or attaches to it when it is still open. */
async function attachPopup(
  context: BrowserContext,
  page: Page,
  open: () => Promise<void>,
): Promise<Popup> {
  const cdp = await context.newCDPSession(page);
  const find = async () =>
    (await cdp.send("Target.getTargets")).targetInfos.find((t) =>
      t.url.endsWith("/popup.html"),
    );
  let target = await find();
  if (!target) await open();
  for (let i = 0; !target && i < 50; i++) {
    await delay(100);
    target = await find();
  }
  if (!target) throw new Error("The popup did not open");
  const { sessionId } = await cdp.send("Target.attachToTarget", {
    targetId: target.targetId,
  });
  let nextId = 1;
  const send = (method: string, params: object) =>
    // biome-ignore lint/suspicious/noExplicitAny: replies are plain CDP JSON
    new Promise<any>((resolve, reject) => {
      const id = nextId++;
      const listener = (event: { sessionId: string; message: string }) => {
        const reply = JSON.parse(event.message);
        if (event.sessionId !== sessionId || reply.id !== id) return;
        cdp.off("Target.receivedMessageFromTarget", listener);
        if (reply.error || reply.result.exceptionDetails)
          reject(new Error(event.message));
        else resolve(reply.result);
      };
      cdp.on("Target.receivedMessageFromTarget", listener);
      const message = JSON.stringify({ id, method, params });
      cdp
        .send("Target.sendMessageToTarget", { sessionId, message })
        .catch(reject);
    });
  const evaluate = async (expression: string): Promise<unknown> =>
    (await send("Runtime.evaluate", { expression })).result.value;
  const element = (selector: string) =>
    `document.querySelector(${JSON.stringify(selector)})`;
  const popup: Popup = {
    text: async (selector) =>
      String(await evaluate(`${element(selector)}.innerText`)),
    click: async (selector) => {
      for (let i = 0; i < 50; i++) {
        if (
          await evaluate(`${element(selector)}?.checkVisibility() ?? false`)
        ) {
          await evaluate(`${element(selector)}.click()`);
          return;
        }
        await delay(100);
      }
      throw new Error(`${selector} is not visible in the popup`);
    },
    reload: async () => {
      await send("Page.reload", {});
    },
    screenshot: async (scale) => {
      const features = [{ name: "prefers-color-scheme", value: "dark" }];
      await send("Emulation.setEmulatedMedia", { features });
      const width = Number(await evaluate("document.body.offsetWidth"));
      const height = Number(await evaluate("document.body.offsetHeight"));
      const clip = { x: 0, y: 0, width, height, scale };
      const { data } = await send("Page.captureScreenshot", {
        format: "png",
        clip,
      });
      return { png: data, width, height };
    },
    closed: async () => {
      for (let i = 0; i < 50; i++) {
        if (!(await find())) return;
        await delay(100);
      }
      throw new Error("The popup did not close");
    },
  };
  return popup;
}

/** Starts Chromium with the built extension, exactly as it ships. */
export async function launchExtension(
  options: LaunchOptions = {},
): Promise<Extension> {
  const dir = fileURLToPath(new URL("../../dist/chrome", import.meta.url));
  const profile = await mkdtemp(path.join(tmpdir(), "ssotrail-profile-"));
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [`--disable-extensions-except=${dir}`, `--load-extension=${dir}`],
    ...options,
  });
  const worker = async () =>
    context.serviceWorkers()[0] ??
    (await context.waitForEvent("serviceworker"));
  const id = new URL((await worker()).url()).host;
  return {
    context,
    worker,
    id,
    openPopup: async (page) => {
      await page.bringToFront();
      return attachPopup(context, page, async () =>
        (await worker()).evaluate(() => chrome.action.openPopup()),
      );
    },
    close: async () => {
      await context.close();
      await rm(profile, {
        recursive: true,
        force: true,
        maxRetries: 5,
        retryDelay: 200,
      });
    },
  };
}
