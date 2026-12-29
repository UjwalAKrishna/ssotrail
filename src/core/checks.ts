import { sha256, toBase64Url } from "./encoding.ts";
import type { Masker } from "./mask.ts";
import { splitUrl } from "./params.ts";
import type { SamlAssertion, SamlSignature } from "./saml.ts";
import { type SignatureCheck, verifySignatures } from "./signature.ts";
import { param, type Step } from "./steps.ts";
import { day, duration, stamp } from "./time.ts";
import type { Finding, Severity } from "./trace.ts";
import type { Certificate } from "./x509.ts";
import type { XmlElement } from "./xml.ts";

export interface CheckOptions {
  /** Findings are stored in shared traces, so every value in them goes through the masker. */
  masker: Masker;
  /** Certificates the service provider is configured to trust. */
  expectedCertificates?: Certificate[];
}

/** Clock differences below this are normal network delay and rounding. */
const SKEW_LIMIT = 60_000;
const SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";

const ORDER: Severity[] = ["problem", "warning", "info", "ok"];

class Report {
  readonly findings: Finding[] = [];

  add(
    severity: Severity,
    id: string,
    title: string,
    detail: string,
    ...steps: Step[]
  ): void {
    const events = [...new Set(steps.map((s) => s.event.seq))];
    this.findings.push({ id, severity, title, detail, events });
  }
}

export async function runChecks(
  steps: Step[],
  options: CheckOptions,
): Promise<Finding[]> {
  const report = new Report();
  checkUnreadable(steps, report);
  await checkSaml(steps, report, options);
  await checkOidc(steps, report, options.masker);
  if (!steps.some((s) => s.kind !== "page")) {
    report.add(
      "info",
      "no-sso",
      "No SAML or OpenID Connect messages in this trace",
      "Start the recording before you press the sign-in button, and stop it after the login fails or finishes.",
    );
  }
  return report.findings.sort(
    (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity),
  );
}

function checkUnreadable(steps: Step[], report: Report): void {
  for (const step of steps) {
    if (step.error === undefined) continue;
    const what = step.kind.startsWith("saml") ? "SAML message" : "ID token";
    report.add(
      "problem",
      "unreadable",
      `The ${what} could not be read`,
      `${step.error}. It may be cut off, encoded twice or encrypted.`,
      step,
    );
  }
}

// ---------------------------------------------------------------------------------------------
// SAML
// ---------------------------------------------------------------------------------------------

const STATUS_HELP: Record<string, string> = {
  AuthnFailed: "The identity provider could not sign the user in.",
  InvalidNameIDPolicy:
    "The identity provider cannot supply the NameID format the app asked for. Change the format in the app or in the identity provider.",
  NoAuthnContext:
    "The identity provider cannot meet the authentication method the app asked for (RequestedAuthnContext).",
  NoPassive: "The app asked for a silent login, but the user has to interact.",
  RequestDenied:
    "The identity provider refused the request. Check that the user is assigned to the app.",
  RequestUnsupported:
    "The identity provider does not support this kind of request.",
  Requester:
    "The identity provider says that the request from the app is wrong.",
  Responder:
    "The identity provider had an error of its own. Its log has the reason.",
  UnknownPrincipal: "The identity provider does not know this user.",
  VersionMismatch: "The two sides do not agree on the SAML version.",
};

function lastPart(urn: string): string {
  return urn.slice(urn.lastIndexOf(":") + 1);
}

/** Time at the receiving server: the browser's clock corrected by the response's Date header. */
function receiverClock(step: Step): {
  now: number | null;
  offset: number | null;
} {
  const { t, serverDate, respondedAt } = step.event;
  if (t === null) return { now: null, offset: null };
  if (serverDate === undefined || respondedAt === undefined)
    return { now: t, offset: null };
  // Date has a resolution of one second, so the middle of that second is the best estimate.
  const offset = serverDate + 500 - respondedAt;
  return Math.abs(offset) < 2000
    ? { now: t, offset: 0 }
    : { now: t + offset, offset };
}

async function checkSaml(
  steps: Step[],
  report: Report,
  options: CheckOptions,
): Promise<void> {
  const requests = steps.filter(
    (s) => s.kind === "saml-request" && s.saml !== undefined,
  );
  const responses = steps.filter((s) => s.saml?.type === "Response");

  for (const request of requests) {
    const answered = responses.some((r) => r.event.seq > request.event.seq);
    const artifact = steps.some(
      (s) => s.kind === "saml-artifact" && s.event.seq > request.event.seq,
    );
    if (!answered && !artifact) {
      report.add(
        "warning",
        "saml-no-response",
        "The identity provider never answered",
        "The trace has a SAML login request but no response after it. The provider may have shown an error page, the user may have stopped, or the recording ended early.",
        request,
      );
    }
  }
  for (const step of steps.filter((s) => s.kind === "saml-artifact")) {
    report.add(
      "info",
      "saml-artifact",
      "The assertion is not in the browser",
      "This login uses the artifact binding: the app fetches the assertion directly from the identity provider, so its contents cannot be checked here.",
      step,
    );
  }
  for (const response of responses)
    await checkResponse(response, requests, report, options);
}

async function checkResponse(
  step: Step,
  requests: Step[],
  report: Report,
  { masker, expectedCertificates = [] }: CheckOptions,
): Promise<void> {
  const message = step.saml;
  if (!message) return;
  const earlier = requests.filter((r) => r.event.seq <= step.event.seq);
  const matched = earlier.find(
    (r) => r.saml?.id !== undefined && r.saml.id === message.inResponseTo,
  );
  const request = matched ?? earlier.at(-1);
  const url = (value: string) => masker.url(value);

  const code = message.status?.code ?? "";
  const success = code === SUCCESS;
  if (success) {
    report.add(
      "ok",
      "saml-status",
      "The identity provider reports success",
      "Status is Success.",
      step,
    );
  } else {
    const reason = lastPart(message.status?.subCode ?? code) || "no status";
    const said = message.status?.message
      ? ` The provider says: "${masker.text(message.status.message)}".`
      : "";
    report.add(
      "problem",
      "saml-status",
      `The identity provider refused the login: ${masker.text(reason)}`,
      `${STATUS_HELP[reason] ?? "The response does not carry the Success status."}${said}`,
      step,
    );
  }

  if (message.inResponseTo === undefined) {
    report.add(
      "info",
      "saml-in-response-to",
      "The identity provider started this login",
      "The response does not answer a request (no InResponseTo). Some apps refuse such logins unless IdP-initiated sign-in is allowed.",
      step,
    );
  } else if (matched) {
    report.add(
      "ok",
      "saml-in-response-to",
      "The response answers the recorded request",
      "InResponseTo equals the ID of the request.",
      matched,
      step,
    );
  } else if (request) {
    report.add(
      "problem",
      "saml-in-response-to",
      "The response answers a different request",
      "InResponseTo does not match the ID of any request in this trace. Typical causes are the back button, a second login in another tab, or a lost session cookie.",
      request,
      step,
    );
  } else {
    report.add(
      "info",
      "saml-in-response-to",
      "The request is not in this trace",
      "The response answers a request that was sent before the recording started, so the two cannot be compared.",
      step,
    );
  }

  checkAddresses(step, request, report, url);
  checkRelayState(step, request, report);

  if (success && message.assertions.length === 0) {
    if (message.encryptedAssertions > 0) {
      report.add(
        "info",
        "saml-encrypted",
        "The assertion is encrypted",
        "Only the app can read it, so audience, validity times and attributes cannot be checked here.",
        step,
      );
    } else {
      report.add(
        "problem",
        "saml-no-assertion",
        "The response has no assertion",
        "The status is Success, but there is nothing in the response that identifies the user.",
        step,
      );
    }
  }
  for (const assertion of message.assertions) {
    checkIssuers(step, assertion, report, url);
    checkAudience(step, request, assertion, report, url);
    checkTimes(step, assertion, report);
  }
  checkClocks(step, report);
  if (success)
    await checkSignatures(step, report, expectedCertificates, masker);

  const status = step.event.status;
  if (status !== undefined && status >= 400) {
    report.add(
      "problem",
      "saml-rejected",
      `The app rejected the response with HTTP ${status}`,
      "The page that received the SAML response returned an error. The other findings show the likely reason; the app's log has the exact one.",
      step,
    );
  }
}

function checkAddresses(
  step: Step,
  request: Step | undefined,
  report: Report,
  url: (value: string) => string,
): void {
  const received = splitUrl(step.event.url).base;
  const wrong: string[] = [];
  const saml = step.saml;
  if (
    saml?.destination !== undefined &&
    splitUrl(saml.destination).base !== received
  ) {
    wrong.push(`Destination is ${url(saml.destination)}`);
  }
  const recipients = new Set(
    saml?.assertions.flatMap((a) => a.confirmations.map((c) => c.recipient)),
  );
  for (const recipient of recipients) {
    if (recipient !== undefined && splitUrl(recipient).base !== received) {
      wrong.push(`Recipient is ${url(recipient)}`);
    }
  }
  const acs = request?.saml?.acsUrl;
  if (acs !== undefined && splitUrl(acs).base !== received) {
    wrong.push(`the request asked for ${url(acs)}`);
  }
  if (wrong.length > 0) {
    report.add(
      "problem",
      "saml-destination",
      "The response went to a different address than it names",
      `The browser posted it to ${url(received)}, but ${wrong.join(", and ")}. Correct the assertion consumer service (ACS) URL in the identity provider, and check http/https, host name and trailing slash. Behind a reverse proxy, the app may be building the wrong URL.`,
      ...(request ? [request, step] : [step]),
    );
  } else if (saml?.destination !== undefined || recipients.size > 0) {
    report.add(
      "ok",
      "saml-destination",
      "The response went to the address it names",
      `Received at ${url(received)}.`,
      step,
    );
  }
}

function checkRelayState(
  step: Step,
  request: Step | undefined,
  report: Report,
): void {
  const sent = request && param(request, "RelayState");
  if (!request || !sent || step.event.otherFields.includes("RelayState"))
    return;
  const returned = param(step, "RelayState");
  if (returned === sent) {
    report.add(
      "ok",
      "saml-relay-state",
      "RelayState came back unchanged",
      "The app can continue where the user started.",
      request,
      step,
    );
  } else {
    report.add(
      "warning",
      "saml-relay-state",
      returned ? "RelayState was changed" : "RelayState was lost",
      "The identity provider must return RelayState exactly as it was sent. Without it the app may send the user to the wrong page or refuse the login.",
      request,
      step,
    );
  }
}

function checkIssuers(
  step: Step,
  assertion: SamlAssertion,
  report: Report,
  url: (value: string) => string,
): void {
  const outer = step.saml?.issuer;
  if (
    outer !== undefined &&
    assertion.issuer !== undefined &&
    outer !== assertion.issuer
  ) {
    report.add(
      "problem",
      "saml-issuer",
      "Response and assertion name different issuers",
      `The response is from ${url(outer)}, the assertion from ${url(assertion.issuer)}. The app expects one identity provider entity ID.`,
      step,
    );
  }
}

function checkAudience(
  step: Step,
  request: Step | undefined,
  assertion: SamlAssertion,
  report: Report,
  url: (value: string) => string,
): void {
  const entityId = request?.saml?.issuer;
  if (assertion.audiences.length === 0) {
    report.add(
      "warning",
      "saml-audience",
      "The assertion has no audience",
      "Most apps require an audience equal to their entity ID.",
      step,
    );
    return;
  }
  const named = assertion.audiences.map(url).join(", ");
  if (entityId === undefined) {
    report.add(
      "info",
      "saml-audience",
      "Check the audience by hand",
      `The assertion is for ${named}. Without the app's request there is nothing to compare it with. It must equal the entity ID of the app.`,
      step,
    );
  } else if (assertion.audiences.includes(entityId)) {
    report.add(
      "ok",
      "saml-audience",
      "The audience is the app",
      `Audience is ${named}.`,
      step,
    );
  } else {
    report.add(
      "problem",
      "saml-audience",
      "The assertion is for a different app",
      `Audience is ${named}, but the app calls itself ${url(entityId)}. Set the audience (SP entity ID) in the identity provider to exactly that value, including case and trailing slash.`,
      ...(request ? [request, step] : [step]),
    );
  }
}

function checkTimes(
  step: Step,
  assertion: SamlAssertion,
  report: Report,
): void {
  const starts = [
    assertion.notBefore,
    ...assertion.confirmations.map((c) => c.notBefore),
  ].filter((v) => v !== undefined);
  const ends = [
    assertion.notOnOrAfter,
    ...assertion.confirmations.map((c) => c.notOnOrAfter),
  ].filter((v) => v !== undefined);
  if (starts.length === 0 && ends.length === 0) {
    report.add(
      "warning",
      "saml-validity",
      "The assertion has no validity period",
      "NotBefore and NotOnOrAfter are both missing. Many apps refuse such assertions.",
      step,
    );
    return;
  }
  const { now } = receiverClock(step);
  if (now === null) {
    report.add(
      "info",
      "saml-validity",
      "The validity period cannot be checked",
      "This file does not say when the response was received.",
      step,
    );
    return;
  }
  const from = starts.length > 0 ? Math.max(...starts) : undefined;
  const until = ends.length > 0 ? Math.min(...ends) : undefined;
  if (from !== undefined && until !== undefined && from >= until) {
    report.add(
      "problem",
      "saml-validity",
      "The validity period is empty",
      `The assertion is valid from ${stamp(from)} until ${stamp(until)}, so it is never valid.`,
      step,
    );
  } else if (from !== undefined && now < from) {
    report.add(
      "problem",
      "saml-validity",
      "The assertion is not valid yet",
      `It becomes valid at ${stamp(from)}, but the app received it at ${stamp(now)} by its own clock: ${duration(from - now)} too early. Correct the clocks with NTP, or allow a small clock skew in the app.`,
      step,
    );
  } else if (until !== undefined && now >= until) {
    report.add(
      "problem",
      "saml-validity",
      "The assertion had expired",
      `It was valid until ${stamp(until)}, but the app received it at ${stamp(now)} by its own clock: ${duration(now - until)} too late. Check the clocks on both sides and the assertion lifetime in the identity provider.`,
      step,
    );
  } else {
    report.add(
      "ok",
      "saml-validity",
      "The assertion was valid when it arrived",
      until === undefined
        ? "It has no end time."
        : `${duration(until - now)} were left.`,
      step,
    );
  }
}

function checkClocks(step: Step, report: Report): void {
  const { now, offset } = receiverClock(step);
  if (now === null || step.event.t === null) return;
  const issued = step.saml?.issueInstant;
  const early = issued === undefined ? 0 : issued - now;
  if (early > SKEW_LIMIT) {
    report.add(
      "warning",
      "saml-clock-skew",
      "The clocks of the two sides differ",
      `The identity provider stamped the response ${duration(early)} later than the app's clock at the moment it arrived. Synchronise both servers with NTP.`,
      step,
    );
  } else if (offset !== null && Math.abs(offset) > SKEW_LIMIT) {
    report.add(
      "warning",
      "saml-clock-skew",
      "The app's clock differs from this computer's",
      `The server that received the response is ${duration(offset)} ${offset > 0 ? "ahead of" : "behind"} this browser, going by its Date header. If this computer's clock is right, correct the server's.`,
      step,
    );
  } else if (issued !== undefined) {
    report.add(
      "ok",
      "saml-clock-skew",
      "No sign of clock skew",
      "The response does not come from the future, and the receiving server agrees with this browser's clock where it could be compared.",
      step,
    );
  }
}

async function checkSignatures(
  step: Step,
  report: Report,
  expected: Certificate[],
  masker: Masker,
): Promise<void> {
  const message = step.saml;
  if (!message) return;
  const signatures = [
    message.signature,
    ...message.assertions.map((a) => a.signature),
  ].filter((s) => s !== undefined);
  const { checks, uncovered } = await verifySignatures(message.root, expected);
  if (checks.length === 0) {
    if (message.encryptedAssertions === 0) {
      report.add(
        "problem",
        "saml-signature",
        "Nothing in the response is signed",
        "Neither the response nor the assertion has a signature. An app must refuse this. Turn on signing in the identity provider.",
        step,
      );
    }
    return;
  }
  if (uncovered.length > 0 || checks.some((c) => c.target && !c.enveloped)) {
    const [first] = uncovered;
    report.add(
      "warning",
      "saml-signature-coverage",
      "A signature does not cover what the app may read",
      `${
        first
          ? `${uncovered.length === 1 ? "An assertion is" : `${uncovered.length} assertions are`} in the message without a signature that covers ${uncovered.length === 1 ? "it" : "them"}, next to something that is signed.`
          : "A signature sits outside the element it refers to."
      } This is the shape of a signature wrapping attack. An app must take the user only from the element that the signature refers to, and refuse the rest.`,
      step,
    );
  }
  if (signatures.length > 0) {
    report.add(
      "ok",
      "saml-signature",
      "The response carries a signature",
      `Signed: ${[message.signature && "response", message.assertions.some((a) => a.signature) && "assertion"].filter(Boolean).join(" and ")}.`,
      step,
    );
  }
  const inexact = inexactReason(step);
  if (inexact !== undefined) {
    report.add(
      "info",
      "saml-signature-check",
      "The signature was not checked",
      inexact,
      step,
    );
  } else {
    for (const check of checks)
      reportSignature(check, step, report, expected, masker);
  }
  if (
    signatures.some(
      (s) => /sha1$/i.test(s.algorithm) || /sha1$/i.test(s.digest),
    )
  ) {
    report.add(
      "warning",
      "saml-sha1",
      "The signature uses SHA-1",
      "Many apps no longer accept SHA-1. Switch the identity provider to RSA-SHA256.",
      step,
    );
  }
  checkCertificates(
    step,
    signatures,
    inexact === undefined ? checks : [],
    report,
    expected,
    masker,
  );
}

/** A signature is over exact bytes, so it can only be checked on the message as it was sent. */
function inexactReason(step: Step): string | undefined {
  if (step.copied)
    return "This file holds only a decoded copy of the message. A copy can differ from what was sent in ways that break the signature.";
  const declaration = /^\s*<\?xml\s[^>]*?\?>/.exec(step.xml ?? "")?.[0] ?? "";
  if (/version\s*=\s*["']1\.1/.test(declaration))
    return "The message is XML 1.1, which is not supported.";
  const encoding = /encoding\s*=\s*["']([^"']*)/.exec(declaration)?.[1];
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the range is ASCII
  const ascii = /^[\x00-\x7f]*$/.test(step.xml ?? "");
  if (
    encoding !== undefined &&
    !/^(utf-?8|us-ascii)$/i.test(encoding) &&
    !ascii
  )
    return "The message declares a character encoding other than UTF-8, which is not supported.";
  return undefined;
}

function signedName(element: XmlElement | undefined): string {
  if (element?.local === "Response") return "the response";
  return element?.local === "Assertion" ? "the assertion" : "the message";
}

function describeCertificate(certificate: Certificate, masker: Masker): string {
  return `${masker.text(certificate.subject) || "no subject"} (SHA-256 ${certificate.fingerprint.slice(0, 16)}...)`;
}

function reportSignature(
  { target, digest, value, signer, expected: trusted, reasons }: SignatureCheck,
  step: Step,
  report: Report,
  expected: Certificate[],
  masker: Masker,
): void {
  const id = "saml-signature-check";
  const what = signedName(target);
  const by = signer ? describeCertificate(signer, masker) : "";
  const why = masker.text(reasons.join("; "));
  if (digest === false) {
    const signature = value
      ? `The signature value itself is intact and was made with ${by}, so the content was changed after signing.`
      : value === false
        ? "The signature value does not fit the certificate either, so the signature may belong to another message."
        : `The signature value was not checked: ${why}.`;
    report.add(
      "problem",
      id,
      `The content of ${what} was changed after signing`,
      `Its digest differs from the one that was signed. ${signature} Look for a proxy, gateway or plug-in that rewrites or reformats the XML.`,
      step,
    );
  } else if (value === false) {
    report.add(
      "problem",
      id,
      `The signature on ${what} does not match the certificate`,
      `${digest ? "The content still has the digest that was signed" : `The content was not checked (${why})`}, but the signature value was not made with the key of ${expected.length > 0 ? "the certificate in the message or the one you expect" : "the certificate in the message"}. The identity provider may be sending an old certificate with a new key, or the signature was damaged or replaced.`,
      step,
    );
  } else if (reasons.length > 0) {
    const partly = digest || value;
    const passed = digest
      ? "The content still has the digest that was signed. The signature value was not checked: "
      : value
        ? `The signature value was made with ${by}. The content was not compared with it: `
        : "It was not checked: ";
    report.add(
      "info",
      id,
      `The signature on ${what} was ${partly ? "only partly checked" : "not checked"}`,
      `${passed}${why}.`,
      step,
    );
  } else {
    report.add(
      "ok",
      id,
      `The signature on ${what} is valid`,
      trusted
        ? `The content is unchanged since it was signed, and the signature was made with the certificate you expect: ${by}.`
        : `The content is unchanged since it was signed, and the signature fits the certificate in the message: ${by}. Anyone can put a certificate in a message, so this does not show who signed it.${expected.length === 0 ? " Paste the certificate your app trusts to check that too." : ""}`,
      step,
    );
  }
}

function checkCertificates(
  step: Step,
  signatures: SamlSignature[],
  checks: SignatureCheck[],
  report: Report,
  expected: Certificate[],
  masker: Masker,
): void {
  if (signatures.some((s) => s.unreadable > 0)) {
    report.add(
      "warning",
      "saml-certificate-unreadable",
      "A certificate in the signature could not be read",
      "The X509Certificate element does not hold a valid certificate.",
      step,
    );
  }
  const signers = checks.flatMap((c) => c.signer ?? []);
  const all = [...signatures.flatMap((s) => s.certificates), ...signers];
  const used = all.filter(
    (c, i) => all.findIndex((o) => o.fingerprint === c.fingerprint) === i,
  );
  if (used.length === 0) {
    report.add(
      "info",
      "saml-certificate",
      "The signature does not include its certificate",
      "The app has to know which certificate to use, so expiry and mismatch cannot be checked here.",
      step,
    );
    return;
  }
  const describe = (c: Certificate) => describeCertificate(c, masker);
  const now = step.event.t;
  let healthy = now !== null;
  for (const certificate of used) {
    if (now === null) continue;
    if (now > certificate.notAfter) {
      healthy = false;
      report.add(
        "problem",
        "saml-certificate-expired",
        "The signing certificate has expired",
        `${describe(certificate)} expired on ${day(certificate.notAfter)}. Roll over to a new certificate in the identity provider and update it in the app. Some apps ignore expiry, others refuse the login.`,
        step,
      );
    } else if (now < certificate.notBefore) {
      healthy = false;
      report.add(
        "problem",
        "saml-certificate-expired",
        "The signing certificate is not valid yet",
        `${describe(certificate)} becomes valid on ${day(certificate.notBefore)}.`,
        step,
      );
    }
  }
  if (expected.length > 0) {
    // Who made the signature decides. The certificates a message names are only the second best.
    const strangers = checks.flatMap((c) =>
      c.signer && !c.expected ? [c.signer] : [],
    );
    const known =
      signers.length > 0
        ? strangers.length > 0
          ? []
          : signers
        : used.filter((c) =>
            expected.some((e) => e.fingerprint === c.fingerprint),
          );
    if (known.length === 0) {
      healthy = false;
      report.add(
        "problem",
        "saml-certificate-mismatch",
        "The response was signed with a different certificate",
        `It ${strangers.length > 0 ? `was made with ${strangers.map(describe).join(", ")}` : `names ${used.map(describe).join(", ")}`}, but you expect ${expected.map(describe).join(", ")}. The identity provider has probably changed its certificate. Load its current metadata into the app.`,
        step,
      );
    } else {
      report.add(
        "ok",
        "saml-certificate-mismatch",
        "The certificate is the expected one",
        describe(known[0] ?? (expected[0] as Certificate)),
        step,
      );
    }
  } else if (used.length > 1) {
    report.add(
      "warning",
      "saml-certificate-mismatch",
      "The response names more than one certificate",
      `Found ${used.map(describe).join(", ")}. The app has to trust the one that made the signature.`,
      step,
    );
  }
  if (healthy) {
    const first = Math.min(...used.map((c) => c.notAfter));
    report.add(
      "ok",
      "saml-certificate-expired",
      "The signing certificate is within its dates",
      `Valid until ${day(first)}.`,
      step,
    );
  }
}

// ---------------------------------------------------------------------------------------------
// OAuth and OpenID Connect
// ---------------------------------------------------------------------------------------------

const ERROR_HELP: Record<string, string> = {
  access_denied: "The user declined, or is not allowed to use this app.",
  account_selection_required:
    "A silent login was asked for, but the user has to choose an account.",
  consent_required:
    "A silent login was asked for, but the user still has to consent.",
  interaction_required:
    "A silent login was asked for, but the user has to interact.",
  invalid_client:
    "The provider does not know this client ID, or the client credentials are wrong.",
  invalid_grant:
    "The code was already used, has expired, or was issued for another client or redirect_uri.",
  invalid_request: "A parameter is missing, repeated or malformed.",
  invalid_scope:
    "The app asked for a scope that the provider does not offer to it.",
  login_required:
    "A silent login was asked for, but the user is not signed in at the provider.",
  redirect_uri_mismatch: "The redirect_uri is not registered for this client.",
  server_error: "The provider had an error of its own.",
  temporarily_unavailable: "The provider is overloaded or under maintenance.",
  unauthorized_client:
    "This client may not use this kind of login. Check its settings at the provider.",
  unsupported_response_type:
    "The provider does not allow this response_type for the client.",
};

function isLoopback(url: string): boolean {
  return /^http:\/\/(?:(?:[\w-]+\.)*localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(
    url,
  );
}

function findCallback(
  steps: Step[],
  request: Step,
  taken: Set<Step>,
): Step | undefined {
  const index = steps.indexOf(request);
  const later = steps.slice(index + 1);
  const free = later.filter((s) => s.kind === "oidc-callback" && !taken.has(s));
  const state = param(request, "state");
  const matching =
    state === undefined
      ? undefined
      : free.find((s) => param(s, "state") === state);
  if (matching) return matching;
  // Without a matching state, the next callback belongs to this request only if no other login
  // started in between.
  const next = later.find(
    (s) => s.kind === "oidc-callback" || s.kind === "oidc-authorize",
  );
  return next?.kind === "oidc-callback" && !taken.has(next) ? next : undefined;
}

async function checkOidc(
  steps: Step[],
  report: Report,
  masker: Masker,
): Promise<void> {
  const url = (value: string) => masker.url(value);
  const taken = new Set<Step>();
  const usedTokenSteps = new Set<Step>();

  for (const request of steps.filter((s) => s.kind === "oidc-authorize")) {
    const callback = findCallback(steps, request, taken);
    if (callback) taken.add(callback);
    checkAuthorize(request, report, url);

    if (!callback) {
      checkMissingCallback(steps, request, report, url);
      continue;
    }
    checkRedirectUri(request, callback, report, url);
    checkState(request, callback, report);
    if (param(callback, "error") !== undefined)
      checkError(callback, report, masker);
    else checkIdToken(request, callback, report, url);

    const code = param(callback, "code");
    const token = steps.find(
      (s) =>
        s.kind === "oidc-token" &&
        code !== undefined &&
        param(s, "code") === code,
    );
    if (token) usedTokenSteps.add(token);
    if (code !== undefined || param(request, "code_challenge") !== undefined) {
      await checkPkce(request, token, report);
    }
    if (token) checkTokenRedirect(request, token, report, url);
    if (callback.event.status !== undefined && callback.event.status >= 400) {
      report.add(
        "problem",
        "oidc-callback-failed",
        `The app's callback page returned HTTP ${callback.event.status}`,
        "The provider sent the user back, but the app failed to finish the login. A server-side token request may have failed; the app's log has the reason.",
        callback,
      );
    }
  }

  for (const callback of steps.filter(
    (s) => s.kind === "oidc-callback" && !taken.has(s),
  )) {
    if (param(callback, "error") !== undefined)
      checkError(callback, report, masker);
    report.add(
      "info",
      "oidc-no-request",
      "A callback without its login request",
      "The request that led to this callback is not in the trace, so state, nonce and redirect_uri cannot be compared.",
      callback,
    );
  }
  for (const token of steps.filter((s) => s.kind === "oidc-token")) {
    checkToken(token, usedTokenSteps.has(token), report);
  }
}

function checkAuthorize(
  request: Step,
  report: Report,
  url: (v: string) => string,
): void {
  const redirectUri = param(request, "redirect_uri");
  if (redirectUri && /^http:/i.test(redirectUri) && !isLoopback(redirectUri)) {
    report.add(
      "warning",
      "oidc-insecure-redirect",
      "The callback address is not HTTPS",
      `redirect_uri is ${url(redirectUri)}. Providers usually refuse plain http except for localhost, and codes sent over it can be read on the network.`,
      request,
    );
  }
  const types = param(request, "response_type")?.split(" ") ?? [];
  if (types.includes("token")) {
    report.add(
      "warning",
      "oidc-implicit",
      "The access token is sent through the browser's address bar",
      "This is the implicit flow (response_type contains token). Providers are removing it. Use the code flow with PKCE.",
      request,
    );
  }
}

function checkMissingCallback(
  steps: Step[],
  request: Step,
  report: Report,
  url: (v: string) => string,
): void {
  const host = (step: Step) => step.target.split("/")[0];
  const redirectUri = param(request, "redirect_uri");
  const after = steps.slice(steps.indexOf(request) + 1);
  const end = after.findIndex((s) => s.kind !== "page");
  const refused = [request, ...(end === -1 ? after : after.slice(0, end))].find(
    (s) => host(s) === host(request) && (s.event.status ?? 0) >= 400,
  );
  if (refused) {
    report.add(
      "problem",
      "oidc-redirect-uri",
      `The provider refused the login request with HTTP ${refused.event.status}`,
      redirectUri === undefined
        ? "It did not send the user back. The request has no redirect_uri; most providers require one."
        : `It did not send the user back, which is what providers do when they do not trust the redirect_uri. Check that ${url(redirectUri)} is registered for this client, character for character, and that the client ID is right.`,
      request,
      refused,
    );
  } else {
    report.add(
      "warning",
      "oidc-no-callback",
      "The provider never sent the user back",
      `The trace has a login request but no callback${redirectUri === undefined ? "" : ` to ${url(redirectUri)}`}. The provider may have shown an error page (often an unregistered redirect_uri), the user may have stopped, or the recording ended early.`,
      request,
    );
  }
}

function checkRedirectUri(
  request: Step,
  callback: Step,
  report: Report,
  url: (v: string) => string,
): void {
  const asked = param(request, "redirect_uri");
  if (asked === undefined) return;
  const got = splitUrl(callback.event.url).base;
  if (normalise(asked) === normalise(got)) {
    report.add(
      "ok",
      "oidc-redirect-uri",
      "The user came back to the requested address",
      `redirect_uri is ${url(asked)}.`,
      request,
      callback,
    );
  } else {
    report.add(
      "problem",
      "oidc-redirect-uri",
      "The callback went to a different address than requested",
      `The app asked for ${url(asked)}, but the browser arrived at ${url(got)}. Compare http/https, host, port, path and trailing slash with what is registered at the provider.`,
      request,
      callback,
    );
  }
}

/** Browsers turn `https://host` into `https://host/` and lower-case the host. */
function normalise(url: string): string {
  const { base } = splitUrl(url);
  try {
    const parsed = new URL(base);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return base;
  }
}

function checkState(request: Step, callback: Step, report: Report): void {
  const sent = param(request, "state");
  const returned = param(callback, "state");
  if (!sent) {
    report.add(
      "warning",
      "oidc-state",
      "The login request has no state",
      "Without state (or PKCE or nonce in its place) the app cannot tell its own login from one started by an attacker.",
      request,
    );
  } else if (returned === sent) {
    report.add(
      "ok",
      "oidc-state",
      "State matches",
      "The callback returned the state that was sent.",
      request,
      callback,
    );
  } else {
    report.add(
      "problem",
      "oidc-state",
      returned ? "State does not match" : "State is missing from the callback",
      "The app must refuse this callback. Typical causes are two logins at once, the back button, or a proxy that drops parameters.",
      request,
      callback,
    );
  }
}

function checkError(callback: Step, report: Report, masker: Masker): void {
  const error = param(callback, "error") ?? "";
  const description = param(callback, "error_description");
  report.add(
    "problem",
    "oidc-error",
    `The provider returned an error: ${masker.text(error) || "no code"}`,
    `${ERROR_HELP[error] ?? "This is not one of the standard error codes; see the provider's documentation."}${description ? ` The provider says: "${masker.text(description)}".` : ""}`,
    callback,
  );
}

function numberClaim(
  claims: Record<string, unknown>,
  name: string,
): number | undefined {
  const value = claims[name];
  return typeof value === "number" && Number.isFinite(value)
    ? value * 1000
    : undefined;
}

function checkIdToken(
  request: Step,
  callback: Step,
  report: Report,
  url: (v: string) => string,
): void {
  const openid =
    param(request, "scope")?.split(" ").includes("openid") ?? false;
  const wantsIdToken =
    param(request, "response_type")?.split(" ").includes("id_token") ?? false;
  const nonce = param(request, "nonce");
  const token = callback.idToken;

  if (!token) {
    if (wantsIdToken && !nonce) {
      report.add(
        "problem",
        "oidc-nonce",
        "The login request has no nonce",
        "nonce is required when the ID token is sent through the browser.",
        request,
      );
    } else if (openid && !nonce && !wantsIdToken) {
      report.add(
        "info",
        "oidc-nonce",
        "The login request has no nonce",
        "nonce is optional in the code flow, but it ties the ID token to this login and protects against replay.",
        request,
      );
    } else if (openid && nonce) {
      report.add(
        "info",
        "oidc-nonce",
        "Nonce was sent; the answer is not visible",
        "The ID token does not pass through the browser in this flow, so the app has to compare the nonce.",
        request,
      );
    }
    return;
  }

  const { claims, header } = token;
  if (!nonce) {
    report.add(
      "problem",
      "oidc-nonce",
      "The login request has no nonce",
      "nonce is required when the ID token is sent through the browser. Without it a stolen token can be replayed.",
      request,
      callback,
    );
  } else if (claims.nonce === nonce) {
    report.add(
      "ok",
      "oidc-nonce",
      "Nonce matches",
      "The ID token carries the nonce that was sent.",
      request,
      callback,
    );
  } else {
    report.add(
      "problem",
      "oidc-nonce",
      claims.nonce === undefined
        ? "The ID token has no nonce"
        : "Nonce does not match",
      "The ID token does not belong to this login request. The app must refuse it.",
      request,
      callback,
    );
  }

  const clientId = param(request, "client_id") ?? "";
  const audiences = (Array.isArray(claims.aud) ? claims.aud : [claims.aud]).map(
    String,
  );
  if (audiences.includes(clientId)) {
    report.add(
      "ok",
      "oidc-audience",
      "The ID token is for this client",
      `aud contains ${url(clientId)}.`,
      callback,
    );
  } else {
    report.add(
      "problem",
      "oidc-audience",
      "The ID token is for a different client",
      `aud is ${audiences.map(url).join(", ")}, but the request came from client ${url(clientId)}.`,
      request,
      callback,
    );
  }

  const issuer = param(callback, "iss");
  if (issuer !== undefined && claims.iss !== issuer) {
    report.add(
      "problem",
      "oidc-issuer",
      "Two different issuers",
      `The callback says ${url(issuer)}, the ID token says ${url(String(claims.iss))}.`,
      callback,
    );
  }
  if (header.alg === "none") {
    report.add(
      "problem",
      "oidc-unsigned",
      "The ID token is not signed",
      "Its algorithm is none. The app must refuse it when it comes through the browser.",
      callback,
    );
  }

  const { now } = receiverClock(callback);
  if (now === null) return;
  const expires = numberClaim(claims, "exp");
  const issued = numberClaim(claims, "iat");
  if (expires === undefined) {
    report.add(
      "problem",
      "oidc-lifetime",
      "The ID token has no expiry",
      "The exp claim is required.",
      callback,
    );
  } else if (now >= expires) {
    report.add(
      "problem",
      "oidc-lifetime",
      "The ID token had expired",
      `It expired at ${stamp(expires)}, ${duration(now - expires)} before the app received it. Check the clocks of both servers.`,
      callback,
    );
  } else if (issued !== undefined && issued - now > SKEW_LIMIT) {
    report.add(
      "warning",
      "oidc-lifetime",
      "The ID token comes from the future",
      `The provider stamped it ${duration(issued - now)} later than the app's clock when it arrived. Synchronise both servers with NTP.`,
      callback,
    );
  } else {
    report.add(
      "ok",
      "oidc-lifetime",
      "The ID token was valid when it arrived",
      `${duration(expires - now)} were left.`,
      callback,
    );
  }
}

async function checkPkce(
  request: Step,
  token: Step | undefined,
  report: Report,
): Promise<void> {
  const challenge = param(request, "code_challenge");
  const method = param(request, "code_challenge_method") ?? "plain";
  const verifier = token && param(token, "code_verifier");
  if (!challenge) {
    report.add(
      "warning",
      "oidc-pkce",
      "The login does not use PKCE",
      "The request has no code_challenge. PKCE is required for browser and mobile apps and recommended for all others.",
      request,
    );
    return;
  }
  if (token && !verifier) {
    report.add(
      "problem",
      "oidc-pkce",
      "The token request lacks the PKCE verifier",
      "The login request sent a code_challenge, so the provider will refuse the token request without code_verifier.",
      request,
      token,
    );
    return;
  }
  if (token && verifier) {
    const expected =
      method === "S256"
        ? toBase64Url(await sha256(new TextEncoder().encode(verifier)))
        : verifier;
    if (expected !== challenge) {
      report.add(
        "problem",
        "oidc-pkce",
        "The PKCE verifier does not fit the challenge",
        "code_verifier does not produce the code_challenge that was sent. Two logins may have overwritten each other's stored verifier, or it was hashed or encoded wrongly.",
        request,
        token,
      );
      return;
    }
  }
  if (method !== "S256") {
    report.add(
      "warning",
      "oidc-pkce",
      "PKCE is used without hashing",
      "code_challenge_method is plain or missing, so the verifier itself is visible in the login request. Use S256.",
      request,
    );
    return;
  }
  report.add(
    "ok",
    "oidc-pkce",
    "PKCE is used",
    token
      ? "The verifier in the token request fits the challenge."
      : "The challenge uses S256. The token request is made by the server, so the verifier is not visible here.",
    ...(token ? [request, token] : [request]),
  );
}

function checkTokenRedirect(
  request: Step,
  token: Step,
  report: Report,
  url: (v: string) => string,
): void {
  const asked = param(request, "redirect_uri");
  const sent = param(token, "redirect_uri");
  if (asked === undefined || sent === asked) return;
  report.add(
    "problem",
    "oidc-token-redirect-uri",
    "The token request names a different redirect_uri",
    `The login request used ${url(asked)}, the token request ${sent === undefined ? "none" : url(sent)}. They must be identical.`,
    request,
    token,
  );
}

function checkToken(token: Step, paired: boolean, report: Report): void {
  if (param(token, "client_secret") !== undefined) {
    report.add(
      "problem",
      "oidc-secret-in-browser",
      "The client secret is in the browser",
      "The page sends client_secret itself, so every visitor can read it. Use PKCE without a secret, or make the token request on the server. Replace the secret.",
      token,
    );
  }
  const status = token.event.status;
  if (status !== undefined && status >= 400) {
    report.add(
      "problem",
      "oidc-token-failed",
      `The token request failed with HTTP ${status}`,
      `The usual reasons are a code that was already used or has expired, a wrong verifier, or a different redirect_uri.${paired ? "" : " No matching callback is in this trace."}`,
      token,
    );
  } else if (token.event.error !== undefined) {
    report.add(
      "problem",
      "oidc-token-failed",
      "The browser could not complete the token request",
      "The request was blocked or the connection failed. If the address is right, the provider may not allow this origin (CORS).",
      token,
    );
  }
}
