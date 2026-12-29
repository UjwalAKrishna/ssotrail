import { createHash } from "node:crypto";
import { runChecks } from "../../src/core/checks.ts";
import { Masker } from "../../src/core/mask.ts";
import { decodeTrace } from "../../src/core/steps.ts";
import {
  createTrace,
  type Finding,
  type Trace,
  type TraceEvent,
} from "../../src/core/trace.ts";
import type { Certificate } from "../../src/core/x509.ts";
import {
  authnRequest,
  jwt,
  type ResponseOptions,
  samlResponse,
  toPost,
  toRedirect,
} from "./saml.ts";

export const NOW = Date.UTC(2026, 11, 27, 10, 0, 0);
export const ACS = "https://app.sp.test/saml/acs";
export const ENTITY_ID = "https://app.sp.test/saml";
export const IDP = "https://login.idp.test/sso";

export function event(seq: number, partial: Partial<TraceEvent>): TraceEvent {
  return {
    seq,
    t: NOW + seq * 1000,
    method: "GET",
    url: "https://app.sp.test/",
    type: "page",
    params: [],
    otherFields: [],
    ...partial,
  };
}

export function trace(events: TraceEvent[]): Trace {
  return {
    ...createTrace("t1", "Test login", NOW),
    endedAt: NOW + 60_000,
    events,
  };
}

export interface SamlLogin extends Partial<ResponseOptions> {
  receivedAt?: string;
  relayState?: string | null;
  /** How far the receiving server's clock is ahead of the browser, in ms. */
  serverOffset?: number;
  status?: string;
  httpStatus?: number;
  omitRequest?: boolean;
}

export function samlLogin(o: SamlLogin = {}): Trace {
  const request = authnRequest({
    id: "_request1",
    issuer: ENTITY_ID,
    acsUrl: ACS,
    destination: IDP,
    issueInstant: new Date(NOW),
  });
  const xml = samlResponse({
    inResponseTo: "_request1",
    destination: ACS,
    issueInstant: new Date(NOW + 1500),
    ...o,
  });
  const relayState = o.relayState === undefined ? "/dashboard" : o.relayState;
  const response = event(2, {
    method: "POST",
    url: o.receivedAt ?? ACS,
    params: [
      { name: "SAMLResponse", value: toPost(xml) },
      ...(relayState === null
        ? []
        : [{ name: "RelayState", value: relayState }]),
    ],
    status: o.httpStatus ?? 302,
  });
  if (o.serverOffset !== undefined) {
    response.respondedAt = NOW + 2100;
    response.serverDate =
      Math.floor((NOW + 2100 + o.serverOffset) / 1000) * 1000;
  }
  const first = event(1, {
    url: `${IDP}?SAMLRequest=${encodeURIComponent(toRedirect(request))}&RelayState=%2Fdashboard`,
    status: 200,
  });
  return trace(o.omitRequest ? [response] : [first, response]);
}

export const VERIFIER = "hush-verifier-hush-verifier-hush-verifier";
export const CHALLENGE = createHash("sha256")
  .update(VERIFIER)
  .digest("base64url");
export const CALLBACK = "https://app.sp.test/callback";

export interface OidcLogin {
  /** Changes to the login request. `null` removes a parameter. */
  request?: Record<string, string | null>;
  callback?: Record<string, string | null>;
  callbackUrl?: string;
  callbackStatus?: number;
  /** Null for a login whose token request is made by the server. */
  token?: Record<string, string | null> | null;
  tokenStatus?: number;
  fragment?: boolean;
}

function query(
  base: Record<string, string>,
  changes: Record<string, string | null> = {},
): string {
  const all = { ...base, ...changes };
  return new URLSearchParams(
    Object.entries(all).filter((e): e is [string, string] => e[1] !== null),
  ).toString();
}

export function oidcLogin(o: OidcLogin = {}): Trace {
  const request = query(
    {
      client_id: "web-app",
      response_type: "code",
      scope: "openid profile",
      redirect_uri: CALLBACK,
      state: "hush-state",
      nonce: "hush-nonce",
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
    },
    o.request,
  );
  const callback = query(
    { code: "hush-code", state: "hush-state" },
    o.callback,
  );
  const events = [
    event(1, {
      url: `https://login.op.test/authorize?${request}`,
      status: 302,
    }),
    event(2, {
      url: `${o.callbackUrl ?? CALLBACK}${o.fragment ? "#" : "?"}${callback}`,
      status: o.callbackStatus ?? 200,
    }),
  ];
  if (o.token !== null) {
    const token = query(
      {
        grant_type: "authorization_code",
        client_id: "web-app",
        code: "hush-code",
        redirect_uri: CALLBACK,
        code_verifier: VERIFIER,
      },
      o.token,
    );
    events.push(
      event(3, {
        method: "POST",
        url: "https://login.op.test/token",
        type: "fetch",
        params: [...new URLSearchParams(token)].map(([name, value]) => ({
          name,
          value,
        })),
        status: o.tokenStatus ?? 200,
      }),
    );
  }
  return trace(events);
}

export function idToken(claims: Record<string, unknown> = {}): string {
  return jwt({
    iss: "https://login.op.test",
    aud: "web-app",
    sub: "hush-subject",
    email: "ada.lovelace@corp.test",
    nonce: "hush-nonce",
    iat: NOW / 1000,
    exp: NOW / 1000 + 3600,
    ...claims,
  });
}

export async function check(
  t: Trace,
  expectedCertificates: Certificate[] = [],
): Promise<Map<string, Finding>> {
  const findings = await runChecks(await decodeTrace(t), {
    masker: new Masker(),
    expectedCertificates,
  });
  return new Map(findings.map((f) => [f.id, f]));
}
