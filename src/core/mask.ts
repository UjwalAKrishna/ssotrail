import { decodeJwt, type Jwt, parseDecodedJwt } from "./jwt.ts";
import { fragmentParams, parseQuery, splitUrl } from "./params.ts";
import { decodeSamlParam, SAMLP } from "./saml.ts";
import type { Finding, Param, Trace, TraceEvent } from "./trace.ts";
import { formatXml, parseXml, type XmlElement } from "./xml.ts";

/**
 * Masking is an allow-list: a value stays readable only when its field is listed here.
 * Everything else is replaced, including fields this version has never heard of.
 */

const PLAIN_PARAMS = new Set([
  "SigAlg",
  "SAMLEncoding",
  "acr_values",
  "audience",
  "client_assertion_type",
  "client_id",
  "code_challenge_method",
  "display",
  "error",
  "error_description",
  "expires_in",
  "grant_type",
  "max_age",
  "prompt",
  "resource",
  "response_mode",
  "response_type",
  "scope",
  "token_type",
  "ui_locales",
]);

const URL_PARAMS = new Set([
  "error_uri",
  "iss",
  "post_logout_redirect_uri",
  "redirect_uri",
]);

const PLAIN_ELEMENTS = new Set([
  "Audience",
  "AuthnContextClassRef",
  "AuthnContextDeclRef",
  "Issuer",
  "RequesterID",
  "StatusMessage",
  "X509Certificate",
]);

const PLAIN_ATTRIBUTES = new Set([
  "Algorithm",
  "AllowCreate",
  "AssertionConsumerServiceIndex",
  "AttributeConsumingServiceIndex",
  "AuthnInstant",
  "Comparison",
  "Consent",
  "ForceAuthn",
  "Format",
  "FriendlyName",
  "ID",
  "Id",
  "InResponseTo",
  "IsPassive",
  "IssueInstant",
  "Method",
  "Name",
  "NameFormat",
  "NameQualifier",
  "NotBefore",
  "NotOnOrAfter",
  "PrefixList",
  "ProtocolBinding",
  "ProviderName",
  "Reason",
  "SPNameQualifier",
  "SessionNotOnOrAfter",
  "Type",
  "URI",
  "Value",
  "Version",
]);

const URL_ATTRIBUTES = new Set([
  "AssertionConsumerServiceURL",
  "Destination",
  "Recipient",
]);

const PLAIN_CLAIMS = new Set([
  "acr",
  "alg",
  "amr",
  "aud",
  "auth_time",
  "azp",
  "enc",
  "exp",
  "iat",
  "iss",
  "kid",
  "nbf",
  "typ",
  "ver",
]);

const MASK = /^MASKED-[0-9a-f]{8}$/;
const EMAIL =
  /[^\s@/?&=<>"'(),;:]+(?:@|%40)[^\s@/?&=<>"'(),;:]+\.[^\s@/?&=<>"'(),;:]+/gi;
const JWT = /\beyJ[\w-]+\.[\w-]+(?:\.[\w-]+)*/g;
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const LONG_NAME = 32;

export function isMask(value: string): boolean {
  return MASK.test(value);
}

/** True when the value was masked or contains a masked part. */
export function hasMask(value: string): boolean {
  return /MASKED-[0-9a-f]{8}/.test(value);
}

/** Path parts that look like a token: long, with both letters and digits. */
function looksSecret(segment: string): boolean {
  return segment.length >= 20 && /\d/.test(segment) && /[a-z]/i.test(segment);
}

/**
 * Replaces values with tags. The same value always gets the same tag from one Masker, so matching
 * values stay visible. Tags are random, not hashes, so they cannot be checked against guesses.
 */
export class Masker {
  readonly #tags = new Map<string, string>();

  value(value: string): string {
    if (value === "" || isMask(value)) return value;
    let tag = this.#tags.get(value);
    if (!tag) {
      const random = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
      tag = `MASKED-${random.toString(16).padStart(8, "0")}`;
      this.#tags.set(value, tag);
    }
    return tag;
  }

  /** Keeps readable text but removes e-mail addresses and tokens found in it. */
  text(text: string): string {
    return text
      .replace(JWT, (m) => this.value(m))
      .replace(EMAIL, (m) => this.value(m));
  }

  param(name: string, value: string, depth = 0): string {
    if (PLAIN_PARAMS.has(name)) return this.text(value);
    if (URL_PARAMS.has(name)) return this.url(value, depth + 1);
    return this.value(value);
  }

  #name(name: string): string {
    return name.length >= LONG_NAME || looksSecret(name)
      ? this.value(name)
      : this.text(name);
  }

  #query(params: Param[], depth: number): string {
    return params
      .map(({ name, value }) => {
        const key = encodeURIComponent(this.#name(name));
        return value === ""
          ? key
          : `${key}=${encodeURIComponent(this.param(name, value, depth))}`;
      })
      .join("&");
  }

  url(url: string, depth = 0): string {
    if (url === "") return url;
    const { base, query, fragment } = splitUrl(url);
    const parts = /^([a-z][a-z0-9+.-]*:\/{0,2})([^/]*)(.*)$/i.exec(base);
    if (!parts || depth > 3) {
      // Not a URL: entity IDs and URNs stay readable, anything token-like does not.
      return looksSecret(url) && !url.startsWith("urn:")
        ? this.value(url)
        : this.text(url);
    }
    const [, scheme = "", authority = "", path = ""] = parts;
    const host = authority.slice(authority.lastIndexOf("@") + 1);
    const segments = path.split("/").map((segment, index) =>
      // Azure and others put a tenant GUID first in the path. It names a company, not a session.
      looksSecret(segment) && !(index === 1 && GUID.test(segment))
        ? this.value(segment)
        : this.text(segment),
    );
    // `data:...` and the like have no host. Only URNs, which are names, stay readable.
    const opaque = scheme.endsWith(":") && scheme.toLowerCase() !== "urn:";
    let out = `${scheme}${opaque ? this.value(host) : this.text(host)}${segments.join("/")}`;
    if (query !== "") out += `?${this.#query(parseQuery(query), depth)}`;
    if (fragment !== "") {
      const params = fragmentParams(fragment);
      const question = fragment.indexOf("?");
      if (params.length > 0) {
        const route =
          question === -1 ? "" : `${this.#route(fragment.slice(0, question))}?`;
        out += `#${route}${this.#query(params, depth)}`;
      } else {
        out += `#${this.#route(fragment)}`;
      }
    }
    return out;
  }

  #route(route: string): string {
    return /^[\w!/.-]*$/.test(route) && !route.split("/").some(looksSecret)
      ? route
      : this.value(route);
  }

  xml(element: XmlElement): XmlElement {
    return {
      ...element,
      text: PLAIN_ELEMENTS.has(element.local)
        ? this.text(element.text)
        : this.value(element.text.trim()),
      attributes: element.attributes.map((a) => ({
        ...a,
        value: this.#attribute(a.name, a.local, a.value),
      })),
      children: element.children.map((c) => this.xml(c)),
      // The ordered copy holds the same text unmasked, and only signature checks need it.
      content: [],
    };
  }

  #attribute(name: string, local: string, value: string): string {
    if (name === "xmlns" || name.startsWith("xmlns:") || name === "xsi:type")
      return value;
    if (URL_ATTRIBUTES.has(local)) return this.url(value);
    return PLAIN_ATTRIBUTES.has(local) ? this.text(value) : this.value(value);
  }

  jwt(jwt: Jwt): Jwt {
    const walk = (object: Record<string, unknown>): Record<string, unknown> =>
      Object.fromEntries(
        Object.entries(object).map(([name, value]) => [
          name,
          this.#claim(name, value),
        ]),
      );
    return { header: walk(jwt.header), claims: walk(jwt.claims) };
  }

  #claim(name: string, value: unknown): unknown {
    if (!PLAIN_CLAIMS.has(name)) {
      return this.value(
        typeof value === "string" ? value : JSON.stringify(value),
      );
    }
    if (name === "iss" && typeof value === "string") return this.url(value);
    if (typeof value === "string") return this.text(value);
    if (Array.isArray(value)) return value.map((v) => this.text(String(v)));
    return typeof value === "number"
      ? value
      : this.value(JSON.stringify(value));
  }
}

async function maskDecoded(
  masker: Masker,
  param: Param,
  stored: string | undefined,
): Promise<string | undefined> {
  try {
    if (param.name === "SAMLRequest" || param.name === "SAMLResponse") {
      const xml = stored ?? (await decodeSamlParam(param.value));
      const root = parseXml(xml);
      return root.ns === SAMLP ? formatXml(masker.xml(root)) : undefined;
    }
    if (param.name === "id_token") {
      const jwt =
        stored === undefined ? decodeJwt(param.value) : parseDecodedJwt(stored);
      return JSON.stringify(masker.jwt(jwt));
    }
  } catch {
    // An unreadable message is masked as a whole. The findings say that it could not be read.
  }
  return undefined;
}

async function maskEvent(
  masker: Masker,
  event: TraceEvent,
): Promise<TraceEvent> {
  const masked: TraceEvent = {
    seq: event.seq,
    t: event.t,
    method: event.method,
    url: masker.url(event.url),
    type: event.type,
    params: event.params.map((p) => ({
      name: p.name,
      value: masker.param(p.name, p.value),
    })),
    otherFields: event.otherFields.map((name) => masker.text(name)),
  };
  if (event.status !== undefined) masked.status = event.status;
  if (event.serverDate !== undefined) masked.serverDate = event.serverDate;
  if (event.respondedAt !== undefined) masked.respondedAt = event.respondedAt;
  if (event.redirect !== undefined)
    masked.redirect = masker.url(event.redirect);
  if (event.error !== undefined) masked.error = masker.text(event.error);

  const { query, fragment } = splitUrl(event.url);
  const decoded: Record<string, string> = {};
  for (const param of [
    ...parseQuery(query),
    ...fragmentParams(fragment),
    ...event.params,
  ]) {
    const text = await maskDecoded(masker, param, event.decoded?.[param.name]);
    if (text !== undefined) decoded[param.name] = text;
  }
  if (Object.keys(decoded).length > 0) masked.decoded = decoded;
  return masked;
}

/** Returns a copy without secrets. Findings must come from the unmasked trace. */
export async function maskTrace(
  trace: Trace,
  findings: Finding[],
  masker = new Masker(),
): Promise<Trace> {
  const events: TraceEvent[] = [];
  for (const event of trace.events) events.push(await maskEvent(masker, event));
  return {
    ...trace,
    name: masker.text(trace.name),
    masked: true,
    events,
    findings,
  };
}
