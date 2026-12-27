import type { Request, Status } from "./messages.ts";

const $ = (id: string) => document.getElementById(id) as HTMLElement;

async function send(request: Request): Promise<Status> {
  const status: Status | null = await chrome.runtime.sendMessage(request);
  if (!status) throw new Error("The recorder did not answer.");
  return status;
}

function plural(count: number): string {
  return `${count} request${count === 1 ? "" : "s"}`;
}

function show({ recording, events }: Status): void {
  $("start").hidden = recording;
  $("stop").hidden = !recording;
  $("state").textContent = recording
    ? `Recording: ${plural(events)} so far. Sign in now.`
    : events > 0
      ? `The last trace has ${plural(events)}. A new recording replaces it.`
      : "Open the sign-in page, then start.";
}

async function openViewer(): Promise<void> {
  await chrome.tabs.create({ url: chrome.runtime.getURL("viewer.html") });
  window.close();
}

async function start(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined) throw new Error("There is no tab to record.");
  const host = tab.url && /^https?:/.test(tab.url) ? new URL(tab.url).host : "";
  show(
    await send({
      type: "start",
      tabId: tab.id,
      name: host ? `Login at ${host}` : "Login",
    }),
  );
}

function run(action: () => Promise<void>): void {
  action().catch((error: unknown) => {
    $("state").textContent =
      error instanceof Error ? error.message : String(error);
  });
}

$("start").addEventListener("click", () => run(start));
$("stop").addEventListener("click", () =>
  run(async () => {
    await send({ type: "stop" });
    await openViewer();
  }),
);
$("view").addEventListener("click", () => run(openViewer));
run(async () => show(await send({ type: "status" })));
