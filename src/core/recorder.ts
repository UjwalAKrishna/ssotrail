import {
  fragmentParams,
  PROTOCOL_PARAMS,
  parseQuery,
  splitUrl,
} from "./params.ts";
import {
  createTrace,
  type Param,
  type RequestType,
  type Trace,
  type TraceEvent,
} from "./trace.ts";

/** Turns webRequest events into a trace. Holds no browser API, so it can be tested on its own. */

export const MAX_EVENTS = 500;
export const MAX_BYTES = 8 * 1024 * 1024;

export interface RequestDetails {
  requestId: string;
  tabId: number;
  url: string;
  method: string;
  /** webRequest resource type. */
  type: string;
  timeStamp: number;
  requestBody?: {
    formData?: Record<string, unknown[]> | null;
    raw?: { bytes?: ArrayBuffer }[] | null;
  } | null;
}

export interface ResponseDetails {
  requestId: string;
  tabId: number;
  url: string;
  timeStamp: number;
  statusCode: number;
  responseHeaders?: { name: string; value?: string }[];
}

export interface RecorderState {
  trace: Trace;
  tabs: number[];
  /** Latest event of each running request. A redirect chain keeps one request ID. */
  running: Record<string, number>;
  bytes: number;
}

const TYPES: Record<string, RequestType> = {
  main_frame: "page",
  sub_frame: "frame",
  xmlhttprequest: "fetch",
};

function readBody(body: RequestDetails["requestBody"]): Param[] {
  if (body?.formData) {
    return Object.entries(body.formData).flatMap(([name, values]) =>
      values.map((value) => ({
        name,
        value: typeof value === "string" ? value : "",
      })),
    );
  }
  const parts =
    body?.raw?.flatMap((part) =>
      part.bytes ? [new Uint8Array(part.bytes)] : [],
    ) ?? [];
  if (parts.length === 0) return [];
  const decoder = new TextDecoder();
  const text =
    parts.map((p) => decoder.decode(p, { stream: true })).join("") +
    decoder.decode();
  // Some libraries send the token request as JSON.
  if (text.trimStart().startsWith("{")) {
    try {
      return Object.entries(JSON.parse(text)).map(([name, value]) => ({
        name,
        value: typeof value === "string" ? value : "",
      }));
    } catch {
      return [];
    }
  }
  return /^[\w.~%+*-]+=/.test(text) ? parseQuery(text) : [];
}

/** Background requests are recorded only when they are part of a login. */
function isLoginFetch(url: string, body: Param[]): boolean {
  const { base, query } = splitUrl(url);
  const names = new Set([...parseQuery(query), ...body].map((p) => p.name));
  return (
    names.has("grant_type") ||
    (names.has("client_id") && names.has("response_type")) ||
    base.endsWith("/.well-known/openid-configuration")
  );
}

function header(details: ResponseDetails, name: string): string | undefined {
  return details.responseHeaders?.find((h) => h.name.toLowerCase() === name)
    ?.value;
}

export class Recorder {
  readonly state: RecorderState;

  constructor(state: RecorderState) {
    this.state = state;
  }

  static start(id: string, name: string, tabId: number, now: number): Recorder {
    return new Recorder({
      trace: createTrace(id, name, now),
      tabs: [tabId],
      running: {},
      bytes: 0,
    });
  }

  watches(tabId: number): boolean {
    return this.state.tabs.includes(tabId);
  }

  watch(tabId: number): void {
    if (!this.watches(tabId)) this.state.tabs.push(tabId);
  }

  /** Returns true when the trace changed. */
  request(details: RequestDetails): boolean {
    const type = TYPES[details.type];
    if (!type || details.method === "OPTIONS" || !/^https?:/i.test(details.url))
      return false;
    const body = readBody(details.requestBody);
    if (type === "fetch" && !isLoginFetch(details.url, body)) return false;

    const { trace, running } = this.state;
    const known = body.filter((p) => PROTOCOL_PARAMS.has(p.name));
    const event: TraceEvent = {
      seq: (trace.events.at(-1)?.seq ?? 0) + 1,
      t: Math.round(details.timeStamp),
      method: details.method,
      url: this.#withFragment(details),
      type,
      params: known,
      otherFields: [
        ...new Set(
          body.filter((p) => !PROTOCOL_PARAMS.has(p.name)).map((p) => p.name),
        ),
      ],
    };
    const size = JSON.stringify(event).length;
    if (
      trace.events.length >= MAX_EVENTS ||
      this.state.bytes + size > MAX_BYTES
    ) {
      const changed = !trace.truncated;
      trace.truncated = true;
      delete running[details.requestId];
      return changed;
    }
    this.state.bytes += size;
    trace.events.push(event);
    running[details.requestId] = event.seq;
    return true;
  }

  /** The fragment of a redirect target is not repeated in the request that follows it. */
  #withFragment(details: RequestDetails): string {
    const redirect = this.#running(details.requestId)?.redirect;
    if (!redirect || details.url.includes("#")) return details.url;
    const { base, query, fragment } = splitUrl(redirect);
    const next = splitUrl(details.url);
    return fragmentParams(fragment).length > 0 &&
      base === next.base &&
      query === next.query
      ? redirect
      : details.url;
  }

  #running(requestId: string): TraceEvent | undefined {
    const seq = this.state.running[requestId];
    return seq === undefined
      ? undefined
      : this.state.trace.events.findLast((e) => e.seq === seq);
  }

  response(details: ResponseDetails): boolean {
    const event = this.#running(details.requestId);
    if (!event) return false;
    event.status = details.statusCode;
    event.respondedAt = Math.round(details.timeStamp);
    const date = Date.parse(header(details, "date") ?? "");
    if (!Number.isNaN(date)) event.serverDate = date;
    const location = header(details, "location");
    if (location && details.statusCode >= 300 && details.statusCode < 400) {
      this.#setRedirect(event, location, details.url);
    }
    return true;
  }

  redirect(details: ResponseDetails & { redirectUrl: string }): boolean {
    const event = this.#running(details.requestId);
    if (!event) return false;
    event.status ??= details.statusCode;
    this.#setRedirect(event, details.redirectUrl, details.url);
    return true;
  }

  #setRedirect(event: TraceEvent, target: string, base: string): void {
    const url = URL.canParse(target, base)
      ? new URL(target, base).href
      : target;
    // The browser may report the target without the fragment that Location had.
    if (
      event.redirect &&
      splitUrl(event.redirect).fragment !== "" &&
      !url.includes("#")
    )
      return;
    this.state.bytes += url.length;
    event.redirect = url;
  }

  finish(details: { requestId: string; error?: string }): boolean {
    const event = this.#running(details.requestId);
    delete this.state.running[details.requestId];
    if (!event || details.error === undefined) return false;
    event.error = details.error;
    return true;
  }

  stop(now: number): Trace {
    this.state.trace.endedAt = now;
    return this.state.trace;
  }
}
