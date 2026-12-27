// Drives the real extension through a failed login and turns it into assets/demo.mp4 and demo.gif.
// Frames are screenshots with a fixed duration, so the result does not depend on machine speed.
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Page } from "playwright";
import { launchExtension, type Popup } from "../../test/support/chromium.ts";
import { APP, startServers } from "../../test/support/servers.ts";

const root = fileURLToPath(new URL("../..", import.meta.url));
const at = (...parts: string[]) => path.join(root, ...parts);
const work = mkdtempSync(path.join(tmpdir(), "ssotrail-demo-"));
const SIZE = { width: 1280, height: 720 };
const SCALE = 1.5;
const FPS = 30;

const frames: { file: string; seconds: number }[] = [];
let caption = "";
let cursor = { x: 900, y: 520 };

interface Overlay {
  caption: string;
  cursor: { x: number; y: number };
  popup: { png: string; width: number; height: number } | null;
}

let popupShot: Overlay["popup"] = null;

/** Draws caption, cursor and the popup's screenshot over the page. Runs in the page. */
function drawOverlay({ caption, cursor, popup }: Overlay): void {
  const get = (id: string, tag: string) => {
    let element = document.getElementById(id) as HTMLElement | null;
    if (!element) {
      element = document.createElement(tag);
      element.id = id;
      (
        document.querySelector("dialog[open]") ?? document.documentElement
      ).append(element);
    }
    return element;
  };
  const bar = get("demo-caption", "div");
  bar.textContent = caption;
  Object.assign(bar.style, {
    position: "fixed",
    left: "0",
    right: "0",
    bottom: "0",
    zIndex: "2147483646",
    padding: "14px 26px",
    textAlign: "center",
    background: "#ffb454",
    color: "#1d1200",
    font: "600 23px/1.3 system-ui, 'Segoe UI', sans-serif",
    whiteSpace: "nowrap",
    margin: "0",
  });
  const pointer = get("demo-cursor", "div");
  if (!pointer.firstChild) {
    pointer.innerHTML =
      '<svg width="26" height="30" viewBox="0 0 26 30"><path d="M3 2v22l6-5 4 9 4-2-4-9h8z" fill="#fff" stroke="#111" stroke-width="2"/></svg>';
  }
  Object.assign(pointer.style, {
    position: "fixed",
    left: `${cursor.x}px`,
    top: `${cursor.y}px`,
    zIndex: "2147483647",
    pointerEvents: "none",
    margin: "0",
  });
  const old = document.getElementById("demo-popup");
  if (!popup) old?.remove();
  else {
    const image = get("demo-popup", "img") as HTMLImageElement;
    image.src = `data:image/png;base64,${popup.png}`;
    Object.assign(image.style, {
      position: "fixed",
      top: "14px",
      right: "24px",
      width: `${popup.width}px`,
      height: `${popup.height}px`,
      borderRadius: "10px",
      boxShadow: "0 14px 50px rgb(0 0 0 / 0.5)",
      zIndex: "2147483645",
      maxWidth: "none",
    });
  }
}

async function shoot(page: Page, seconds: number): Promise<void> {
  // The overlay moves into an open dialog and back, because a dialog is drawn above everything.
  await page.evaluate(() => {
    const home =
      document.querySelector("dialog[open]") ?? document.documentElement;
    for (const id of ["demo-caption", "demo-cursor"]) {
      const element = document.getElementById(id);
      if (element && element.parentElement !== home) home.append(element);
    }
  });
  await page.evaluate(drawOverlay, { caption, cursor, popup: popupShot });
  if (popupShot) {
    await page.waitForFunction(
      () =>
        (document.getElementById("demo-popup") as HTMLImageElement | null)
          ?.complete,
    );
  }
  const file = path.join(work, `${String(frames.length).padStart(5, "0")}.png`);
  await page.screenshot({ path: file });
  frames.push({ file, seconds });
}

async function moveTo(page: Page, x: number, y: number): Promise<void> {
  const from = cursor;
  const count = 18;
  for (let i = 1; i <= count; i++) {
    const p = i / count;
    const eased = p < 0.5 ? 2 * p * p : 1 - (2 - 2 * p) ** 2 / 2;
    cursor = {
      x: from.x + (x - from.x) * eased,
      y: from.y + (y - from.y) * eased,
    };
    await shoot(page, 1 / FPS);
  }
  await shoot(page, 0.35);
}

async function moveToElement(page: Page, selector: string): Promise<void> {
  const box = await page.locator(selector).first().boundingBox();
  if (!box) throw new Error(`${selector} is not on the page`);
  await moveTo(
    page,
    box.x + Math.min(box.width / 2, 120),
    box.y + box.height / 2,
  );
}

async function scrollToElement(
  page: Page,
  selector: string,
  margin: number,
): Promise<void> {
  const [from, to] = await page.evaluate(
    ([s, m]) => {
      const top = document.querySelector(s)?.getBoundingClientRect().top ?? 0;
      return [scrollY, Math.max(0, scrollY + top - m)] as const;
    },
    [selector, margin] as const,
  );
  for (let i = 1; i <= 20; i++) {
    const p = 1 - (1 - i / 20) ** 3;
    await page.evaluate((y) => scrollTo(0, y), from + (to - from) * p);
    await shoot(page, 1 / FPS);
  }
}

/** Shows the real popup over the page and moves the cursor to one of its buttons. */
async function popupTo(
  page: Page,
  popup: Popup,
  buttonY: number,
  hold: number,
): Promise<void> {
  popupShot = await popup.screenshot(SCALE);
  await shoot(page, hold);
  await moveTo(page, SIZE.width - 24 - popupShot.width / 2, 14 + buttonY);
}

const stopServers = await startServers();
const extension = await launchExtension({
  viewport: SIZE,
  deviceScaleFactor: SCALE,
  colorScheme: "dark",
});
try {
  const page = await extension.context.newPage();

  caption = "The login fails, and the app only says this.";
  await page.goto(`${APP}/saml/login?case=audience`);
  await page.click("button");
  await page.waitForURL(/\/saml\/acs$/);
  await shoot(page, 3);

  caption = "Open ssotrail and record the tab.";
  let popup = await extension.openPopup(page);
  await page.waitForTimeout(400);
  await popupTo(page, popup, 88, 1.6);
  await popup.click("#start");
  await page.waitForTimeout(500);
  popupShot = await popup.screenshot(SCALE);
  await shoot(page, 1.6);
  popupShot = null;

  caption = "Sign in as usual. Typed passwords are not recorded.";
  await page.goto(`${APP}/saml/login?case=audience`);
  await shoot(page, 1.4);
  await moveToElement(page, "button");
  await page.click("button");
  await page.waitForURL(/\/saml\/acs$/);
  await shoot(page, 1);

  caption = "Stop, and the trace opens.";
  popup = await extension.openPopup(page);
  await popup.reload();
  await page.waitForTimeout(400);
  await popupTo(page, popup, 88, 1.2);
  const opened = extension.context.waitForEvent("page");
  await popup.click("#stop");
  const viewer = await opened;
  await viewer.waitForSelector(".timeline");
  await popup.closed();
  popupShot = null;

  caption = "It says what is wrong and what to change.";
  await shoot(viewer, 5);
  await scrollToElement(viewer, ".columns", 12);
  caption = "Every step in order, decoded, with secrets masked.";
  await shoot(viewer, 4.5);
  await viewer.evaluate(() => scrollTo(0, 0));

  caption = "Compare it with a login that worked.";
  await moveToElement(viewer, "#compare");
  const chooser = viewer.waitForEvent("filechooser");
  await viewer.click("#compare");
  await (await chooser).setFiles(at("examples/good-login.json"));
  await viewer.waitForSelector(".compare");
  await shoot(viewer, 4.5);

  caption = "Export it with secrets masked, ready to review and send.";
  await moveToElement(viewer, "#export");
  await viewer.click("#export");
  await shoot(viewer, 1.5);
  await moveToElement(viewer, "#export-go");
  await shoot(viewer, 2);
  await viewer.click("#export-cancel");

  caption = "OpenID Connect and OAuth work the same way.";
  await viewer.goto(pathToFileURL(at("dist/ssotrail-viewer.html")).href);
  await viewer.setInputFiles("#file", at("examples/overwritten-pkce.json"));
  await viewer.waitForSelector(".timeline");
  cursor = { x: 1130, y: 640 };
  await shoot(viewer, 5);

  const card = await extension.context.newPage();
  await card.goto(pathToFileURL(at("scripts/demo/end.html")).href);
  await card.screenshot({ path: path.join(work, "end.png") });
  frames.push({ file: path.join(work, "end.png"), seconds: 3.5 });

  const og = await extension.context.newPage();
  await og.setViewportSize({ width: 1280, height: 640 });
  await og.goto(pathToFileURL(at("scripts/demo/og.html")).href);
  await og.screenshot({ path: at("assets/og-preview.png"), scale: "css" });
} finally {
  await extension.close();
  await stopServers();
}

const total = frames.reduce((sum, f) => sum + f.seconds, 0);
if (total < 30 || total > 60)
  throw new Error(`The video is ${total.toFixed(1)} s, not 30-60 s`);

// The concat demuxer ignores the last duration unless the last file is named again.
const last = frames.at(-1)?.file ?? "";
const lines = frames.map(
  (f) => `file '${f.file.replaceAll("\\", "/")}'\nduration ${f.seconds}`,
);
writeFileSync(
  path.join(work, "list.txt"),
  `${lines.join("\n")}\nfile '${last.replaceAll("\\", "/")}'\n`,
);
const ffmpeg = (...args: string[]) =>
  execFileSync(
    "ffmpeg",
    ["-hide_banner", "-loglevel", "error", "-y", ...args],
    { stdio: "inherit" },
  );
const input = ["-f", "concat", "-safe", "0", "-i", path.join(work, "list.txt")];
const mp4 = at("assets/demo.mp4");
ffmpeg(
  ...input,
  ...[
    "-vf",
    `fps=${FPS},scale=1920:1080`,
    "-c:v",
    "libx264",
    "-preset",
    "slow",
    "-crf",
    "20",
  ],
  ...["-pix_fmt", "yuv420p", "-movflags", "+faststart", mp4],
);
const palette =
  "fps=10,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle";
ffmpeg("-i", mp4, "-vf", palette, at("assets/demo.gif"));

mkdirSync(at("website"), { recursive: true });
ffmpeg(
  "-ss",
  "18",
  "-i",
  mp4,
  "-frames:v",
  "1",
  "-q:v",
  "3",
  at("website/poster.jpg"),
);
copyFileSync(mp4, at("website/demo.mp4"));
copyFileSync(at("assets/og-preview.png"), at("website/og-preview.png"));
rmSync(work, { recursive: true, force: true });
const megabytes = (file: string) => (statSync(at(file)).size / 1e6).toFixed(2);
console.log(
  `${total.toFixed(1)} s, demo.mp4 ${megabytes("assets/demo.mp4")} MB, demo.gif ${megabytes("assets/demo.gif")} MB`,
);
if (
  Number(megabytes("assets/demo.mp4")) >= 10 ||
  Number(megabytes("assets/demo.gif")) >= 5
) {
  throw new Error("A demo file is too large");
}
