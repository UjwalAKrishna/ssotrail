/** The trace format. This is what is recorded, exported and opened again. */

export const TRACE_FORMAT = "ssotrail-trace";
export const TRACE_VERSION = 1;

export interface Param {
  name: string;
  value: string;
}

export type RequestType = "page" | "frame" | "fetch";

export interface TraceEvent {
  seq: number;
  /** When the browser sent the request, in ms since the epoch. Null when an imported file has no times. */
  t: number | null;
  method: string;
  /** Full URL including the fragment. */
  url: string;
  type: RequestType;
  /** SAML and OIDC form fields of a POST body. */
  params: Param[];
  /** Names of the other form fields. Their values are never recorded. */
  otherFields: string[];
  status?: number;
  /** Absolute target of a redirect response. */
  redirect?: string;
  /** The response's Date header, in ms since the epoch. */
  serverDate?: number;
  /** When the response headers arrived, in ms since the epoch. */
  respondedAt?: number;
  /** Network error reported by the browser. */
  error?: string;
  /** Decoded and masked messages by parameter name. Only in masked or imported traces. */
  decoded?: Record<string, string>;
}

export type Severity = "problem" | "warning" | "info" | "ok";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  /** `seq` of the events the finding came from. */
  events: number[];
}

export interface Trace {
  format: typeof TRACE_FORMAT;
  version: typeof TRACE_VERSION;
  id: string;
  name: string;
  startedAt: number | null;
  endedAt: number | null;
  /** True when secrets were removed. */
  masked: boolean;
  /** True when a size limit cut the recording short. */
  truncated: boolean;
  events: TraceEvent[];
  /** Results computed before masking. Only in masked traces. */
  findings?: Finding[];
}

export function createTrace(
  id: string,
  name: string,
  startedAt: number | null,
): Trace {
  return {
    format: TRACE_FORMAT,
    version: TRACE_VERSION,
    id,
    name,
    startedAt,
    endedAt: null,
    masked: false,
    truncated: false,
    events: [],
  };
}

export class TraceFormatError extends Error {}

const SEVERITIES = new Set(["problem", "warning", "info", "ok"]);
const TYPES = new Set(["page", "frame", "fetch"]);

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function need<T>(ok: boolean, value: unknown, what: string): T {
  if (!ok)
    throw new TraceFormatError(
      `This file is not a valid ssotrail trace: ${what}.`,
    );
  return value as T;
}

function text(value: unknown, what: string): string {
  return need(typeof value === "string", value, `${what} must be text`);
}

function numberOrNull(value: unknown, what: string): number | null {
  return need(
    value === null || Number.isFinite(value),
    value,
    `${what} must be a number`,
  );
}

function optionalNumber(value: unknown, what: string): number | undefined {
  return need(
    value === undefined || Number.isFinite(value),
    value,
    `${what} must be a number`,
  );
}

function list(value: unknown, what: string): unknown[] {
  return need(Array.isArray(value), value, `${what} must be a list`);
}

function parseEvent(raw: unknown, index: number): TraceEvent {
  const at = `event ${index + 1}`;
  const e = need<Json>(isObject(raw), raw, `${at} must be an object`);
  const event: TraceEvent = {
    seq: need(Number.isInteger(e.seq), e.seq, `${at} needs a number`),
    t: numberOrNull(e.t, `${at} time`),
    method: text(e.method, `${at} method`),
    url: text(e.url, `${at} url`),
    type: need(
      TYPES.has(e.type as string),
      e.type,
      `${at} has an unknown type`,
    ),
    params: list(e.params, `${at} params`).map((p) => {
      const param = need<Json>(isObject(p), p, `${at} params`);
      return {
        name: text(param.name, `${at} parameter name`),
        value: text(param.value, `${at} parameter value`),
      };
    }),
    otherFields: list(e.otherFields, `${at} fields`).map((f) =>
      text(f, `${at} field name`),
    ),
  };
  const status = optionalNumber(e.status, `${at} status`);
  const serverDate = optionalNumber(e.serverDate, `${at} server date`);
  const respondedAt = optionalNumber(e.respondedAt, `${at} response time`);
  if (status !== undefined) event.status = status;
  if (serverDate !== undefined) event.serverDate = serverDate;
  if (respondedAt !== undefined) event.respondedAt = respondedAt;
  if (e.redirect !== undefined)
    event.redirect = text(e.redirect, `${at} redirect`);
  if (e.error !== undefined) event.error = text(e.error, `${at} error`);
  if (e.decoded !== undefined) {
    const decoded = need<Json>(
      isObject(e.decoded),
      e.decoded,
      `${at} decoded messages`,
    );
    event.decoded = Object.fromEntries(
      Object.entries(decoded).map(([name, value]) => [
        name,
        text(value, `${at} decoded message`),
      ]),
    );
  }
  return event;
}

function parseFinding(raw: unknown): Finding {
  const f = need<Json>(isObject(raw), raw, "a finding must be an object");
  return {
    id: text(f.id, "finding id"),
    severity: need(
      SEVERITIES.has(f.severity as string),
      f.severity,
      "unknown finding severity",
    ),
    title: text(f.title, "finding title"),
    detail: text(f.detail, "finding detail"),
    events: list(f.events, "finding events").map((n) =>
      need<number>(Number.isInteger(n), n, "finding events must be numbers"),
    ),
  };
}

/** Checks every field of an untrusted object and copies only the known ones. */
export function parseTrace(raw: unknown): Trace {
  const o = need<Json>(isObject(raw), raw, "it is not an object");
  need(o.format === TRACE_FORMAT, o.format, "the format marker is missing");
  if (o.version !== TRACE_VERSION) {
    throw new TraceFormatError(
      `This trace uses format version ${String(o.version)}. This viewer reads version ${TRACE_VERSION}.`,
    );
  }
  const trace: Trace = {
    format: TRACE_FORMAT,
    version: TRACE_VERSION,
    id: text(o.id, "id"),
    name: text(o.name, "name"),
    startedAt: numberOrNull(o.startedAt, "startedAt"),
    endedAt: numberOrNull(o.endedAt, "endedAt"),
    masked: need(
      typeof o.masked === "boolean",
      o.masked,
      "masked must be true or false",
    ),
    truncated: need(
      typeof o.truncated === "boolean",
      o.truncated,
      "truncated must be true or false",
    ),
    events: list(o.events, "events").map(parseEvent),
  };
  if (o.findings !== undefined)
    trace.findings = list(o.findings, "findings").map(parseFinding);
  return trace;
}
