import type { Param, TraceEvent } from "./trace.ts";

/** Form fields that belong to SAML, OAuth or OpenID Connect. Only these are recorded with a value. */
export const PROTOCOL_PARAMS: ReadonlySet<string> = new Set([
  "SAMLRequest",
  "SAMLResponse",
  "SAMLart",
  "RelayState",
  "SigAlg",
  "Signature",
  "SAMLEncoding",
  "access_token",
  "acr_values",
  "audience",
  "claims",
  "client_assertion",
  "client_assertion_type",
  "client_id",
  "client_secret",
  "code",
  "code_challenge",
  "code_challenge_method",
  "code_verifier",
  "display",
  "error",
  "error_description",
  "error_uri",
  "expires_in",
  "grant_type",
  "id_token",
  "id_token_hint",
  "iss",
  "login_hint",
  "max_age",
  "nonce",
  "post_logout_redirect_uri",
  "prompt",
  "redirect_uri",
  "refresh_token",
  "request",
  "request_uri",
  "resource",
  "response",
  "response_mode",
  "response_type",
  "scope",
  "session_state",
  "state",
  "token_type",
  "ui_locales",
]);

function decodeComponent(value: string): string {
  const spaced = value.replaceAll("+", " ");
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

/** Reads `a=1&b=2`. Broken percent escapes are kept as they are instead of throwing. */
export function parseQuery(query: string): Param[] {
  return query
    .split("&")
    .filter((part) => part !== "")
    .map((part) => {
      const eq = part.indexOf("=");
      return eq === -1
        ? { name: decodeComponent(part), value: "" }
        : {
            name: decodeComponent(part.slice(0, eq)),
            value: decodeComponent(part.slice(eq + 1)),
          };
    });
}

export interface SplitUrl {
  /** Everything before `?` and `#`. */
  base: string;
  query: string;
  fragment: string;
}

export function splitUrl(url: string): SplitUrl {
  const hash = url.indexOf("#");
  const beforeHash = hash === -1 ? url : url.slice(0, hash);
  const question = beforeHash.indexOf("?");
  return {
    base: question === -1 ? beforeHash : beforeHash.slice(0, question),
    query: question === -1 ? "" : beforeHash.slice(question + 1),
    fragment: hash === -1 ? "" : url.slice(hash + 1),
  };
}

/** A fragment such as `state=1&code=2`, or the query part of a client-side route like `/cb?code=2`. */
export function fragmentParams(fragment: string): Param[] {
  const question = fragment.indexOf("?");
  const source = question === -1 ? fragment : fragment.slice(question + 1);
  return source.includes("=") ? parseQuery(source) : [];
}

export type Place = "query" | "fragment" | "body";

export interface PlacedParam extends Param {
  place: Place;
}

export function eventParams(
  event: Pick<TraceEvent, "url" | "params">,
): PlacedParam[] {
  const { query, fragment } = splitUrl(event.url);
  return [
    ...parseQuery(query).map((p) => ({ ...p, place: "query" as const })),
    ...fragmentParams(fragment).map((p) => ({
      ...p,
      place: "fragment" as const,
    })),
    ...event.params.map((p) => ({ ...p, place: "body" as const })),
  ];
}

/** Host and path, for titles. Falls back to the text itself when it is not a URL. */
export function shortUrl(url: string): string {
  const { base } = splitUrl(url);
  const scheme = base.indexOf("://");
  return scheme === -1 ? base : base.slice(scheme + 3);
}
