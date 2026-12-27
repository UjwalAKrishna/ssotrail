import { hasMask } from "./mask.ts";
import type { SamlSignature } from "./saml.ts";
import { param, type Step } from "./steps.ts";
import { day, duration, stamp } from "./time.ts";

export interface Fact {
  label: string;
  value: string;
  /**
   * What two traces are compared by. Values that differ in every login (IDs, times, tokens) use a
   * stable form here, so that only real differences show up.
   */
  compare: string;
}

class Facts {
  readonly list: Fact[] = [];

  add(label: string, value: string | undefined, compare?: string): void {
    if (value === undefined || value === "") return;
    this.list.push({
      label,
      value,
      compare: compare ?? (hasMask(value) ? "present" : value),
    });
  }

  /** A value that is new in every login. */
  unique(label: string, value: string | undefined): void {
    this.add(label, value, "present");
  }

  time(label: string, value: number | undefined): void {
    this.add(label, value === undefined ? undefined : stamp(value), "present");
  }

  window(
    label: string,
    from: number | undefined,
    until: number | undefined,
  ): void {
    if (from === undefined && until === undefined) return;
    const text = `${from === undefined ? "any time" : stamp(from)} to ${until === undefined ? "no end" : stamp(until)}`;
    this.add(
      label,
      text,
      from === undefined || until === undefined
        ? "one-sided"
        : duration(until - from),
    );
  }
}

function algorithm(uri: string): string {
  return uri.slice(Math.max(uri.lastIndexOf("#"), uri.lastIndexOf("/")) + 1);
}

function addSignature(
  facts: Facts,
  what: string,
  signature: SamlSignature | undefined,
): void {
  facts.add(
    `${what} signature`,
    signature ? algorithm(signature.algorithm) || "unknown" : "none",
  );
  for (const c of signature?.certificates ?? []) {
    facts.add(
      `${what} certificate`,
      `${c.subject || "no subject"}, valid ${day(c.notBefore)} to ${day(c.notAfter)}, SHA-256 ${c.fingerprint}`,
      c.fingerprint,
    );
  }
}

function addSaml(facts: Facts, step: Step): void {
  const message = step.saml;
  if (!message) return;
  facts.add("Issuer", message.issuer);
  facts.add("Destination", message.destination);
  if (message.status) {
    facts.add("Status", message.status.code);
    facts.add("Status detail", message.status.subCode);
    facts.add("Status message", message.status.message);
  }
  facts.add("ACS URL", message.acsUrl);
  facts.add("NameID policy", message.nameIdPolicy);
  if (message.forceAuthn) facts.add("ForceAuthn", "true");
  facts.unique("ID", message.id);
  facts.unique("In response to", message.inResponseTo);
  facts.time("Issued", message.issueInstant);
  if (message.type === "Response")
    addSignature(facts, "Response", message.signature);
  else if (message.signature) addSignature(facts, "Request", message.signature);
  facts.add("Signature algorithm (URL)", param(step, "SigAlg"));
  if (message.encryptedAssertions > 0) {
    facts.add("Encrypted assertions", String(message.encryptedAssertions));
  }
  for (const a of message.assertions) {
    facts.add("Assertion issuer", a.issuer);
    facts.add("NameID format", a.nameIdFormat);
    facts.add("NameID", a.nameId);
    facts.add("Audience", a.audiences.join(", "));
    facts.window("Valid", a.notBefore, a.notOnOrAfter);
    for (const c of a.confirmations) {
      facts.add("Recipient", c.recipient);
      facts.window("Confirmation valid", c.notBefore, c.notOnOrAfter);
    }
    facts.add("Authentication", a.authnContext);
    facts.time("Session ends", a.sessionNotOnOrAfter);
    addSignature(facts, "Assertion", a.signature);
    for (const { name, values } of a.attributes) {
      facts.add(
        `Attribute ${name}`,
        values.join(", ") || "(empty)",
        `${values.length} value${values.length === 1 ? "" : "s"}`,
      );
    }
  }
}

const UNIQUE_PARAMS = new Set([
  "access_token",
  "client_assertion",
  "code",
  "code_challenge",
  "code_verifier",
  "id_token",
  "id_token_hint",
  "nonce",
  "refresh_token",
  "RelayState",
  "SAMLart",
  "SAMLRequest",
  "SAMLResponse",
  "session_state",
  "Signature",
  "state",
]);

function addOidc(facts: Facts, step: Step): void {
  for (const { name, value } of step.params) {
    if (UNIQUE_PARAMS.has(name)) facts.unique(name, value || "(empty)");
    else facts.add(name, value || "(empty)");
  }
  if (!step.idToken) return;
  const { header, claims } = step.idToken;
  for (const [name, value] of Object.entries(header)) {
    facts.add(`ID token header ${name}`, printable(value));
  }
  for (const [name, value] of Object.entries(claims)) {
    if (
      ["exp", "iat", "nbf", "auth_time"].includes(name) &&
      typeof value === "number"
    ) {
      facts.time(`ID token ${name}`, value * 1000);
    } else if (["nonce", "at_hash", "c_hash", "jti", "sid"].includes(name)) {
      facts.unique(`ID token ${name}`, printable(value));
    } else {
      facts.add(`ID token ${name}`, printable(value));
    }
  }
}

function printable(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

/** The facts of a step that the detail pane shows and that comparisons use. */
export function stepFacts(step: Step): Fact[] {
  const facts = new Facts();
  const { event } = step;
  if (step.handedOver) facts.add("Opened outside the browser", "yes");
  else
    facts.add(
      "HTTP status",
      event.status === undefined ? undefined : String(event.status),
    );
  facts.add("Network error", event.error);
  if (step.kind.startsWith("saml")) {
    addSaml(facts, step);
    facts.unique("RelayState", param(step, "RelayState"));
  } else if (step.kind !== "page") {
    addOidc(facts, step);
  }
  return facts.list;
}
