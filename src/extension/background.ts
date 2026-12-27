import {
  Recorder,
  type RecorderState,
  type RequestDetails,
  type ResponseDetails,
} from "../core/recorder.ts";
import {
  RECORDER_KEY,
  type Request,
  type Status,
  TRACE_KEY,
} from "./messages.ts";

/**
 * The browser may stop this script at any time and start it again for the next event, so the state
 * lives in storage.session. Listeners are registered on every start, because an event that woke the
 * script is lost otherwise, and removed again when no recording is running.
 */

type NetworkEvent =
  | { kind: "request"; details: RequestDetails }
  | { kind: "response"; details: ResponseDetails }
  | { kind: "redirect"; details: ResponseDetails & { redirectUrl: string } }
  | {
      kind: "finish";
      details: {
        requestId: string;
        tabId: number;
        timeStamp: number;
        error?: string;
      };
    };

/** How long events of an unknown tab wait for the news that a recorded tab opened it. */
const UNKNOWN_TAB_WAIT = 3000;
const FILTER: chrome.webRequest.RequestFilter = {
  urls: ["http://*/*", "https://*/*"],
  types: ["main_frame", "sub_frame", "xmlhttprequest"],
};

let recorder: Recorder | null = null;
let unknown: NetworkEvent[] = [];

let queue: Promise<unknown> = load();

/** Runs tasks one after another, in the order in which the browser reported the events. */
function enqueue<T>(task: () => T | Promise<T>): Promise<T> {
  const result = queue.then(task);
  queue = result.catch((error: unknown) => console.error(error));
  return result;
}

async function load(): Promise<void> {
  const stored = await chrome.storage.session.get(RECORDER_KEY);
  const state = stored[RECORDER_KEY] as RecorderState | undefined;
  if (state) recorder = new Recorder(state);
  else removeListeners();
}

async function save(): Promise<void> {
  if (!recorder) return;
  await chrome.storage.session.set({
    [RECORDER_KEY]: recorder.state,
    [TRACE_KEY]: recorder.state.trace,
  });
  await showBadge();
}

async function showBadge(): Promise<void> {
  await chrome.action.setBadgeBackgroundColor({ color: "#c62839" });
  await chrome.action.setBadgeText({ text: recorder ? "REC" : "" });
}

function apply(target: Recorder, event: NetworkEvent): boolean {
  switch (event.kind) {
    case "request":
      return target.request(event.details);
    case "response":
      return target.response(event.details);
    case "redirect":
      return target.redirect(event.details);
    case "finish":
      return target.finish(event.details);
  }
}

function onNetwork(event: NetworkEvent): void {
  void enqueue(async () => {
    if (!recorder) return;
    if (recorder.watches(event.details.tabId)) {
      if (apply(recorder, event)) await save();
      return;
    }
    // Kept in memory for a moment, never stored.
    const oldest = event.details.timeStamp - UNKNOWN_TAB_WAIT;
    unknown = unknown.filter((e) => e.details.timeStamp >= oldest);
    if (event.details.tabId >= 0) unknown.push(event);
  });
}

const onRequest = (
  details: chrome.webRequest.OnBeforeRequestDetails,
): undefined => {
  onNetwork({ kind: "request", details: details as RequestDetails });
};
const onHeaders = (
  details: chrome.webRequest.OnHeadersReceivedDetails,
): undefined => {
  onNetwork({ kind: "response", details });
};
const onRedirect = (
  details: chrome.webRequest.OnBeforeRedirectDetails,
): void => {
  onNetwork({ kind: "redirect", details });
};
const onFinish = (
  details:
    | chrome.webRequest.OnCompletedDetails
    | chrome.webRequest.OnErrorOccurredDetails,
): void => {
  const { requestId, tabId, timeStamp } = details;
  const failed =
    "error" in details && details.error ? { error: details.error } : {};
  onNetwork({
    kind: "finish",
    details: { requestId, tabId, timeStamp, ...failed },
  });
};
const onWindowOpened = (
  details: chrome.webNavigation.WebNavigationSourceCallbackDetails,
): void => {
  void enqueue(async () => {
    if (!recorder?.watches(details.sourceTabId)) return;
    recorder.watch(details.tabId);
    for (const event of unknown) {
      if (event.details.tabId === details.tabId) apply(recorder, event);
    }
    unknown = [];
    await save();
  });
};

function addListeners(): void {
  chrome.webRequest.onBeforeRequest.addListener(onRequest, FILTER, [
    "requestBody",
  ]);
  chrome.webRequest.onHeadersReceived.addListener(onHeaders, FILTER, [
    "responseHeaders",
  ]);
  chrome.webRequest.onBeforeRedirect.addListener(onRedirect, FILTER);
  chrome.webRequest.onCompleted.addListener(onFinish, FILTER);
  chrome.webRequest.onErrorOccurred.addListener(onFinish, FILTER);
  chrome.webNavigation.onCreatedNavigationTarget.addListener(onWindowOpened);
}

function removeListeners(): void {
  chrome.webRequest.onBeforeRequest.removeListener(onRequest);
  chrome.webRequest.onHeadersReceived.removeListener(onHeaders);
  chrome.webRequest.onBeforeRedirect.removeListener(onRedirect);
  chrome.webRequest.onCompleted.removeListener(onFinish);
  chrome.webRequest.onErrorOccurred.removeListener(onFinish);
  chrome.webNavigation.onCreatedNavigationTarget.removeListener(onWindowOpened);
}

async function status(): Promise<Status> {
  const stored = await chrome.storage.session.get(TRACE_KEY);
  const trace = stored[TRACE_KEY] as RecorderState["trace"] | undefined;
  return { recording: recorder !== null, events: trace?.events.length ?? 0 };
}

async function handle(request: Request): Promise<Status> {
  if (request.type === "start") {
    if (!recorder) addListeners();
    unknown = [];
    recorder = Recorder.start(
      crypto.randomUUID(),
      request.name,
      request.tabId,
      Date.now(),
    );
    await save();
  } else if (request.type === "stop" && recorder) {
    const trace = recorder.stop(Date.now());
    recorder = null;
    unknown = [];
    removeListeners();
    await chrome.storage.session.set({ [TRACE_KEY]: trace });
    await chrome.storage.session.remove(RECORDER_KEY);
    await showBadge();
  }
  return status();
}

addListeners();
chrome.runtime.onMessage.addListener((request: Request, _sender, respond) => {
  enqueue(() => handle(request)).then(respond, () => respond(null));
  return true;
});
