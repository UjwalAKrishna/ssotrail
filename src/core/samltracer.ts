import { eventParams, PROTOCOL_PARAMS } from "./params.ts";
import { decodeSamlParam } from "./saml.ts";
import {
  createTrace,
  type Param,
  type Trace,
  type TraceEvent,
  TraceFormatError,
} from "./trace.ts";

/** Reads the JSON file written by SAML-tracer's export, in its current and its older form. */

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isSamlTracerExport(
  raw: unknown,
): raw is { requests: unknown[] } {
  return (
    isObject(raw) && Array.isArray(raw.requests) && raw.format === undefined
  );
}

/** Pairs are `["name", "value"]`, or `{ name, value }` for headers since version 1.0. */
function readPairs(raw: unknown): Param[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((item: unknown) => {
    const [name, value] = Array.isArray(item)
      ? item
      : isObject(item)
        ? [item.name, item.value]
        : [];
    return typeof name === "string"
      ? [{ name, value: typeof value === "string" ? value : "" }]
      : [];
  });
}

function header(headers: Param[], name: string): string | undefined {
  return headers.find((h) => h.name.toLowerCase() === name)?.value;
}

/** SAML-tracer can replace POST values by hashes or stars. Such a value no longer decodes. */
async function isIntact(params: Param[]): Promise<boolean> {
  const message = params.find(
    (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest",
  );
  if (!message) return !params.some((p) => /^\*+$/.test(p.value));
  try {
    return (await decodeSamlParam(message.value)).trimStart().startsWith("<");
  } catch {
    return false;
  }
}

async function readRequest(
  raw: unknown,
  seq: number,
): Promise<TraceEvent | null> {
  if (
    !isObject(raw) ||
    typeof raw.url !== "string" ||
    typeof raw.method !== "string"
  ) {
    throw new TraceFormatError(
      `Request ${seq} in this SAML-tracer file has no method or URL.`,
    );
  }
  const requestHeaders = readPairs(raw.requestHeaders);
  const responseHeaders = readPairs(raw.responseHeaders);
  const post = readPairs(raw.post);
  const intact = await isIntact(post);
  const known = post.filter((p) => PROTOCOL_PARAMS.has(p.name));
  const messageName = known.find(
    (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest",
  )?.name;

  const event: TraceEvent = {
    seq,
    t: null,
    method: raw.method,
    url: raw.url,
    type: "page",
    params: intact ? known : known.filter((p) => p.name === messageName),
    otherFields: post
      .filter(
        (p) =>
          !PROTOCOL_PARAMS.has(p.name) || (!intact && p.name !== messageName),
      )
      .map((p) => p.name),
  };
  const isPage = /text\/html/i.test(header(requestHeaders, "accept") ?? "");
  const isProtocol = eventParams(event).some((p) =>
    PROTOCOL_PARAMS.has(p.name),
  );
  if (!isPage && !isProtocol) return null;
  if (!isPage) event.type = "fetch";

  const date = Date.parse(header(responseHeaders, "date") ?? "");
  if (!Number.isNaN(date)) event.t = date;
  if (typeof raw.responseStatus === "number") event.status = raw.responseStatus;
  const location = header(responseHeaders, "location");
  if (location)
    event.redirect = URL.canParse(location, raw.url)
      ? new URL(location, raw.url).href
      : location;

  // The message as it was sent is better than SAML-tracer's decoded copy: signatures depend on it.
  const message = eventParams(event).find(
    (p) => p.name === "SAMLResponse" || p.name === "SAMLRequest",
  );
  if (
    message &&
    typeof raw.saml === "string" &&
    raw.saml !== "" &&
    !(await isIntact([message]))
  )
    event.decoded = { [message.name]: raw.saml };
  return event;
}

export async function importSamlTracer(raw: {
  requests: unknown[];
}): Promise<Trace> {
  const events: TraceEvent[] = [];
  for (const request of raw.requests) {
    const event = await readRequest(request, events.length + 1);
    if (event) events.push(event);
  }
  if (events.length === 0)
    throw new TraceFormatError("This SAML-tracer file has no page requests.");
  const times = events.flatMap((e) => (e.t === null ? [] : [e.t]));
  const trace = createTrace(
    "samltracer-import",
    "SAML-tracer import",
    times[0] ?? null,
  );
  trace.endedAt = times.at(-1) ?? null;
  trace.events = events;
  return trace;
}
