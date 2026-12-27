import { fromBase64, inflateRaw, utf8 } from "./encoding.ts";
import { type Certificate, parseCertificate } from "./x509.ts";
import { attr, child, children, parseXml, type XmlElement } from "./xml.ts";

export const SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const DS = "http://www.w3.org/2000/09/xmldsig#";

export interface SamlSignature {
  algorithm: string;
  digest: string;
  certificates: Certificate[];
  /** Embedded certificates that could not be read. */
  unreadable: number;
}

export interface SamlConfirmation {
  recipient?: string;
  notBefore?: number;
  notOnOrAfter?: number;
  inResponseTo?: string;
}

export interface SamlAssertion {
  id?: string;
  issuer?: string;
  nameId?: string;
  nameIdFormat?: string;
  audiences: string[];
  notBefore?: number;
  notOnOrAfter?: number;
  confirmations: SamlConfirmation[];
  authnContext?: string;
  sessionNotOnOrAfter?: number;
  attributes: { name: string; values: string[] }[];
  signature?: SamlSignature;
}

export interface SamlMessage {
  /** Local name of the root element, for example `AuthnRequest`. */
  type: string;
  root: XmlElement;
  id?: string;
  issueInstant?: number;
  destination?: string;
  issuer?: string;
  inResponseTo?: string;
  signature?: SamlSignature;
  /** AuthnRequest only. */
  acsUrl?: string;
  nameIdPolicy?: string;
  forceAuthn: boolean;
  /** Responses only. */
  status?: { code: string; subCode?: string; message?: string };
  assertions: SamlAssertion[];
  encryptedAssertions: number;
}

/** Decodes a `SAMLRequest` or `SAMLResponse` value. The redirect binding deflates it, POST does not. */
export async function decodeSamlParam(value: string): Promise<string> {
  const bytes = fromBase64(value);
  // A plain message starts with "<" or a byte order mark. Some products deflate on POST or skip
  // it on redirect, so the content decides, not the binding.
  const start = bytes[0];
  if (start === 0x3c || start === 0xef) return utf8(bytes);
  try {
    return utf8(await inflateRaw(bytes));
  } catch {
    return utf8(bytes);
  }
}

/** Reads an xs:dateTime. SAML times are UTC, so a missing zone means UTC. */
export function parseTime(text: string | undefined): number | undefined {
  if (!text) return undefined;
  const zoned = /(?:Z|[+-]\d{2}:\d{2})$/.test(text) ? text : `${text}Z`;
  const time = Date.parse(zoned);
  return Number.isNaN(time) ? undefined : time;
}

function textOf(element: XmlElement | undefined): string | undefined {
  return element?.text.trim() || undefined;
}

/** Drops keys that are undefined, so optional fields are absent rather than empty. */
function compact<T extends object>(
  value: { [K in keyof T]: T[K] | undefined },
): T {
  return Object.fromEntries(
    Object.entries(value).filter(([, v]) => v !== undefined),
  ) as T;
}

/** Only a signature that is a direct child covers the element, so nested ones are not reported. */
async function readSignature(
  element: XmlElement,
): Promise<SamlSignature | undefined> {
  const signature = child(element, DS, "Signature");
  if (!signature) return undefined;
  const info = child(signature, DS, "SignedInfo");
  const certificates: Certificate[] = [];
  let unreadable = 0;
  for (const data of children(
    child(signature, DS, "KeyInfo"),
    DS,
    "X509Data",
  )) {
    for (const node of children(data, DS, "X509Certificate")) {
      try {
        certificates.push(await parseCertificate(node.text));
      } catch {
        unreadable += 1;
      }
    }
  }
  return {
    algorithm: attr(child(info, DS, "SignatureMethod"), "Algorithm") ?? "",
    digest:
      attr(
        child(child(info, DS, "Reference"), DS, "DigestMethod"),
        "Algorithm",
      ) ?? "",
    certificates,
    unreadable,
  };
}

async function readAssertion(element: XmlElement): Promise<SamlAssertion> {
  const subject = child(element, SAML, "Subject");
  const nameId = child(subject, SAML, "NameID");
  const conditions = child(element, SAML, "Conditions");
  const statement = child(element, SAML, "AuthnStatement");
  return compact<SamlAssertion>({
    id: attr(element, "ID"),
    issuer: textOf(child(element, SAML, "Issuer")),
    nameId: textOf(nameId),
    nameIdFormat: attr(nameId, "Format"),
    audiences: children(conditions, SAML, "AudienceRestriction").flatMap((r) =>
      children(r, SAML, "Audience").map((a) => a.text.trim()),
    ),
    notBefore: parseTime(attr(conditions, "NotBefore")),
    notOnOrAfter: parseTime(attr(conditions, "NotOnOrAfter")),
    confirmations: children(subject, SAML, "SubjectConfirmation").map((c) => {
      const data = child(c, SAML, "SubjectConfirmationData");
      return compact<SamlConfirmation>({
        recipient: attr(data, "Recipient"),
        notBefore: parseTime(attr(data, "NotBefore")),
        notOnOrAfter: parseTime(attr(data, "NotOnOrAfter")),
        inResponseTo: attr(data, "InResponseTo"),
      });
    }),
    authnContext: textOf(
      child(
        child(statement, SAML, "AuthnContext"),
        SAML,
        "AuthnContextClassRef",
      ),
    ),
    sessionNotOnOrAfter: parseTime(attr(statement, "SessionNotOnOrAfter")),
    attributes: children(element, SAML, "AttributeStatement").flatMap((s) =>
      children(s, SAML, "Attribute").map((a) => ({
        name: attr(a, "Name") ?? "",
        values: children(a, SAML, "AttributeValue").map((v) => v.text.trim()),
      })),
    ),
    signature: await readSignature(element),
  });
}

export async function readSamlMessage(xml: string): Promise<SamlMessage> {
  const root = parseXml(xml);
  if (root.ns !== SAMLP) throw new Error("The XML is not a SAML 2.0 message");
  const status = child(root, SAMLP, "Status");
  const code = child(status, SAMLP, "StatusCode");
  const assertions: SamlAssertion[] = [];
  for (const a of children(root, SAML, "Assertion"))
    assertions.push(await readAssertion(a));
  return compact<SamlMessage>({
    type: root.local,
    root,
    id: attr(root, "ID"),
    issueInstant: parseTime(attr(root, "IssueInstant")),
    destination: attr(root, "Destination"),
    issuer: textOf(child(root, SAML, "Issuer")),
    inResponseTo: attr(root, "InResponseTo"),
    signature: await readSignature(root),
    acsUrl: attr(root, "AssertionConsumerServiceURL"),
    nameIdPolicy: attr(child(root, SAMLP, "NameIDPolicy"), "Format"),
    forceAuthn: /^(true|1)$/.test(attr(root, "ForceAuthn") ?? ""),
    status:
      code &&
      compact<NonNullable<SamlMessage["status"]>>({
        code: attr(code, "Value") ?? "",
        subCode: attr(child(code, SAMLP, "StatusCode"), "Value"),
        message: textOf(child(status, SAMLP, "StatusMessage")),
      }),
    assertions,
    encryptedAssertions: children(root, SAML, "EncryptedAssertion").length,
  });
}
