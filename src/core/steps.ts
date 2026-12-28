import { decodeJwt, type Jwt, parseDecodedJwt } from "./jwt.ts";
import { eventParams, type PlacedParam, shortUrl, splitUrl } from "./params.ts";
import { decodeSamlParam, readSamlMessage, type SamlMessage } from "./saml.ts";
import type { Trace, TraceEvent } from "./trace.ts";

export type StepKind =
  | "page"
  | "saml-request"
  | "saml-response"
  | "saml-logout"
  | "saml-artifact"
  | "oidc-authorize"
  | "oidc-callback"
  | "oidc-token"
  | "oidc-logout"
  | "oidc-discovery";

export interface Step {
  kind: StepKind;
  event: TraceEvent;
  title: string;
  /** Host and path the request went to. */
  target: string;
  params: PlacedParam[];
  saml?: SamlMessage;
  /** Decoded XML text of the SAML message. */
  xml?: string;
  /** The file holds only a decoded copy of the message, not the bytes that were sent. */
  copied?: boolean;
  idToken?: Jwt;
  /** Why a message could not be read. */
  error?: string;
  /** A later page of the provider whose address still carries the login request. */
  repeated?: boolean;
  /** The browser never sent this request; it is the target of a redirect to an app scheme. */
  handedOver?: boolean;
}

export function param(
  step: Pick<Step, "params">,
  name: string,
): string | undefined {
  return step.params.find((p) => p.name === name)?.value;
}

const CALLBACK_PARAMS = ["code", "error", "id_token", "access_token"];

function sameEndpoint(a: string, b: string): boolean {
  return splitUrl(a).base === splitUrl(b).base;
}

function classify(
  event: TraceEvent,
  params: PlacedParam[],
  redirectUris: string[],
): StepKind {
  const has = (name: string) => params.some((p) => p.name === name);
  if (has("SAMLResponse")) return "saml-response";
  if (has("SAMLRequest")) return "saml-request";
  if (has("SAMLart")) return "saml-artifact";
  if (event.method === "POST" && has("grant_type")) return "oidc-token";
  if (has("client_id") && (has("response_type") || has("request_uri")))
    return "oidc-authorize";
  if (
    CALLBACK_PARAMS.some(has) &&
    (has("state") || redirectUris.some((uri) => sameEndpoint(uri, event.url)))
  ) {
    return "oidc-callback";
  }
  if (has("id_token_hint") || has("post_logout_redirect_uri"))
    return "oidc-logout";
  if (splitUrl(event.url).base.endsWith("/.well-known/openid-configuration")) {
    return "oidc-discovery";
  }
  return "page";
}

const SAML_TITLES: Record<string, string> = {
  AuthnRequest: "SAML login request",
  Response: "SAML response",
  LogoutRequest: "SAML logout request",
  LogoutResponse: "SAML logout response",
};

function title(step: Step): string {
  switch (step.kind) {
    case "saml-request":
      return "SAML login request";
    case "saml-response":
      return "SAML response";
    case "saml-logout":
      return SAML_TITLES[step.saml?.type ?? ""] ?? "SAML message";
    case "saml-artifact":
      return "SAML artifact";
    case "oidc-authorize":
      return param(step, "scope")?.split(" ").includes("openid")
        ? "OpenID Connect login request"
        : "OAuth authorization request";
    case "oidc-callback":
      return param(step, "error") === undefined
        ? "Callback to the app"
        : "Callback with an error";
    case "oidc-token":
      return "Token request from the browser";
    case "oidc-logout":
      return "OpenID Connect logout";
    case "oidc-discovery":
      return "Provider configuration";
    case "page":
      if (step.repeated) return "Page of the provider";
      return step.event.type === "frame" ? "Embedded page" : "Page";
  }
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function decodeStep(
  event: TraceEvent,
  redirectUris: string[],
): Promise<Step> {
  const params = eventParams(event);
  const step: Step = {
    kind: classify(event, params, redirectUris),
    event,
    title: "",
    target: shortUrl(event.url),
    params,
  };
  if (step.kind === "saml-request" || step.kind === "saml-response") {
    const name = step.kind === "saml-request" ? "SAMLRequest" : "SAMLResponse";
    try {
      const copy = event.decoded?.[name];
      if (copy !== undefined) step.copied = true;
      step.xml = copy ?? (await decodeSamlParam(param(step, name) ?? ""));
      step.saml = await readSamlMessage(step.xml);
      if (step.saml.type !== "AuthnRequest" && step.saml.type !== "Response") {
        step.kind = "saml-logout";
      }
    } catch (error) {
      step.error = message(error);
    }
  }
  const token = param(step, "id_token");
  if (step.kind === "oidc-callback" && token !== undefined) {
    try {
      const stored = event.decoded?.id_token;
      step.idToken =
        stored === undefined ? decodeJwt(token) : parseDecodedJwt(stored);
    } catch (error) {
      step.error = message(error);
    }
  }
  step.title = title(step);
  return step;
}

/** What makes a login request unique, or undefined when it has nothing unique. */
function requestKey(step: Step): string | undefined {
  if (step.kind === "saml-request") return step.saml?.id;
  if (step.kind !== "oidc-authorize") return undefined;
  const unique =
    param(step, "state") ??
    param(step, "nonce") ??
    param(step, "code_challenge");
  return unique && `${param(step, "client_id")} ${unique}`;
}

/** Turns recorded events into the steps of the login, in order. */
export async function decodeTrace(
  trace: Pick<Trace, "events">,
): Promise<Step[]> {
  const steps: Step[] = [];
  const redirectUris: string[] = [];
  const seen = new Set<string>();
  for (const event of trace.events) {
    const step = await decodeStep(event, redirectUris);
    steps.push(step);
    // Many providers keep the request in the address of their password and consent pages.
    const key = requestKey(step);
    if (key !== undefined && seen.has(key)) {
      step.kind = "page";
      step.repeated = true;
      step.title = title(step);
    } else if (key !== undefined) {
      seen.add(key);
    }
    const redirectUri =
      step.kind === "oidc-authorize" ? param(step, "redirect_uri") : undefined;
    if (redirectUri) redirectUris.push(redirectUri);

    // A redirect to an app scheme such as myapp://callback leaves the browser, so no request follows.
    if (event.redirect && !/^https?:/i.test(event.redirect)) {
      const next = await decodeStep(
        {
          ...event,
          method: "GET",
          url: event.redirect,
          type: "page",
          params: [],
          otherFields: [],
        },
        redirectUris,
      );
      if (next.kind !== "page") steps.push({ ...next, handedOver: true });
    }
  }
  return steps;
}
