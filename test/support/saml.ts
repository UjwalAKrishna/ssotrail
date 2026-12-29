import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { canonicalize } from "../../src/core/c14n.ts";
import { parseXml, type XmlElement } from "../../src/core/xml.ts";
import { createSigner, type Signer, signBytes } from "./pki.ts";

export type CertificateName = "current" | "rotated" | "expired";

const YEARS: Record<CertificateName, [string, string, string]> = {
  current: ["login.idp.test signing 2026", "2026-01-01", "2046-01-01"],
  rotated: ["login.idp.test signing 2027", "2026-06-01", "2046-06-01"],
  expired: ["login.idp.test signing 2024", "2024-01-01", "2026-01-01"],
};
const signers = new Map<CertificateName, Signer>();

/** The identity provider's key with this certificate. Made once per process. */
export function idpSigner(which: CertificateName): Signer {
  const known = signers.get(which);
  if (known) return known;
  const [name, from, until] = YEARS[which];
  const signer = createSigner({
    name,
    from: new Date(from),
    until: new Date(until),
  });
  signers.set(which, signer);
  return signer;
}

export function certificatePem(name: CertificateName): string {
  return idpSigner(name).pem;
}

export interface AuthnRequestOptions {
  id: string;
  issuer: string;
  acsUrl: string;
  destination: string;
  issueInstant?: Date;
}

export function authnRequest(o: AuthnRequestOptions): string {
  return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${o.id}" Version="2.0" IssueInstant="${(o.issueInstant ?? new Date()).toISOString()}" Destination="${o.destination}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="${o.acsUrl}"><saml:Issuer>${o.issuer}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>`;
}

export interface ResponseOptions {
  inResponseTo?: string;
  destination: string;
  recipient?: string;
  issuer?: string;
  assertionIssuer?: string;
  audience?: string;
  issueInstant: Date;
  notBefore?: Date;
  notOnOrAfter?: Date;
  status?: string;
  subStatus?: string;
  statusMessage?: string;
  signed?: boolean;
  certificate?: CertificateName;
  signatureAlgorithm?: string;
  /** Text to replace after signing, as a proxy that rewrites the message would do. */
  rewrite?: [string, string];
  /** Which elements are signed. */
  sign?: ("assertion" | "response")[];
  user?: string;
}

const DS = "http://www.w3.org/2000/09/xmldsig#";
const EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const MORE = "http://www.w3.org/2001/04/xmldsig-more#";
const DIGESTS: Record<string, string> = {
  sha1: `${DS}sha1`,
  sha256: "http://www.w3.org/2001/04/xmlenc#sha256",
  sha384: `${MORE}sha384`,
  sha512: "http://www.w3.org/2001/04/xmlenc#sha512",
};

export interface SignOptions {
  signer?: Signer;
  algorithm?: string;
  digest?: string;
  canonicalization?: string;
  transforms?: string[];
  prefixList?: string;
  /** Certificates put into KeyInfo. The signer's own by default. */
  certificates?: string[];
}

export function findById(element: XmlElement, id: string): XmlElement {
  const queue = [element];
  for (const e of queue) {
    if (e.attributes.some((a) => a.name === "ID" && a.value === id)) return e;
    queue.push(...e.children);
  }
  throw new Error(`No element ${id}`);
}

/**
 * Signs the element with this ID as an identity provider does and puts the signature after its Issuer.
 * SignedInfo is written in its canonical form, so only the content goes through `canonicalize`.
 * test/fixtures/signatures shows that `canonicalize` agrees with other software.
 */
export function signElement(
  xml: string,
  id: string,
  o: SignOptions = {},
): string {
  const signer = o.signer ?? idpSigner("current");
  const algorithm = o.algorithm ?? `${MORE}rsa-sha256`;
  const hash = /sha\d+$/.exec(algorithm)?.[0] ?? "sha256";
  const digest = o.digest ?? hash;
  const list = o.prefixList
    ? `<ec:InclusiveNamespaces xmlns:ec="${EXCLUSIVE}" PrefixList="${o.prefixList}"></ec:InclusiveNamespaces>`
    : "";
  const transforms = (
    o.transforms ?? [`${DS}enveloped-signature`, EXCLUSIVE]
  ).map(
    (t) =>
      `<ds:Transform Algorithm="${t}">${t === EXCLUSIVE ? list : ""}</ds:Transform>`,
  );
  const content = canonicalize(findById(parseXml(xml), id), {
    inclusive: o.prefixList?.split(" ") ?? [],
  });
  const value = createHash(digest).update(content).digest("base64");
  const info = `<ds:CanonicalizationMethod Algorithm="${o.canonicalization ?? EXCLUSIVE}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${algorithm}"></ds:SignatureMethod><ds:Reference URI="#${id}"><ds:Transforms>${transforms.join("")}</ds:Transforms><ds:DigestMethod Algorithm="${DIGESTS[digest]}"></ds:DigestMethod><ds:DigestValue>${value}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const signed = signBytes(
    signer,
    hash,
    `<ds:SignedInfo xmlns:ds="${DS}">${info}`,
  );
  const certificates = (o.certificates ?? [signer.body])
    .map((c) => `<ds:X509Certificate>${c}</ds:X509Certificate>`)
    .join("");
  const signature = `<ds:Signature xmlns:ds="${DS}"><ds:SignedInfo>${info}<ds:SignatureValue>${signed}</ds:SignatureValue>${certificates && `<ds:KeyInfo><ds:X509Data>${certificates}</ds:X509Data></ds:KeyInfo>`}</ds:Signature>`;
  const at = xml.indexOf("</saml:Issuer>", xml.indexOf(` ID="${id}"`));
  if (at === -1) throw new Error(`${id} has no Issuer`);
  const split = at + "</saml:Issuer>".length;
  return xml.slice(0, split) + signature + xml.slice(split);
}

export function samlResponse(o: ResponseOptions): string {
  const issued = o.issueInstant.getTime();
  const notBefore = (o.notBefore ?? new Date(issued - 30_000)).toISOString();
  const notOnOrAfter = (
    o.notOnOrAfter ?? new Date(issued + 300_000)
  ).toISOString();
  const issuer = o.issuer ?? "https://login.idp.test/metadata";
  const status = o.status ?? "Success";
  const user = o.user ?? "ada.lovelace@corp.test";
  const inResponseTo = o.inResponseTo
    ? ` InResponseTo="${o.inResponseTo}"`
    : "";
  const assertion =
    status === "Success"
      ? `<saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="${o.issueInstant.toISOString()}"><saml:Issuer>${o.assertionIssuer ?? issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${user}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${o.recipient ?? o.destination}"${inResponseTo}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">${o.audience === "" ? "" : `<saml:AudienceRestriction><saml:Audience>${o.audience ?? "https://app.sp.test/saml"}</saml:Audience></saml:AudienceRestriction>`}</saml:Conditions><saml:AuthnStatement AuthnInstant="${o.issueInstant.toISOString()}" SessionIndex="_hush-session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>Hush Projects</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`
      : "";
  let xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response1" Version="2.0" IssueInstant="${o.issueInstant.toISOString()}" Destination="${o.destination}"${inResponseTo}><saml:Issuer>${issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}">${o.subStatus ? `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${o.subStatus}"/>` : ""}</samlp:StatusCode>${o.statusMessage ? `<samlp:StatusMessage>${o.statusMessage}</samlp:StatusMessage>` : ""}</samlp:Status>${assertion}</samlp:Response>`;
  if (o.signed === false) return xml;
  const options: SignOptions = {
    signer: idpSigner(o.certificate ?? "current"),
    ...(o.signatureAlgorithm && { algorithm: o.signatureAlgorithm }),
  };
  // An assertion is signed before the response around it.
  const parts = o.sign ?? ["assertion"];
  if (assertion && parts.includes("assertion"))
    xml = signElement(xml, "_assertion1", options);
  if (parts.includes("response")) xml = signElement(xml, "_response1", options);
  return o.rewrite ? xml.replace(...o.rewrite) : xml;
}

export function toPost(xml: string): string {
  return Buffer.from(xml).toString("base64");
}

export function toRedirect(xml: string): string {
  return deflateRawSync(xml).toString("base64");
}

export function jwt(
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): string {
  const part = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${part({ alg: "RS256", kid: "key-1", ...header })}.${part(claims)}.c2lnbmF0dXJl`;
}
