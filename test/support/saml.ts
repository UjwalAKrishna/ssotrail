import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";

export type CertificateName = "current" | "rotated" | "expired";

export function certificatePem(name: CertificateName): string {
  return readFileSync(
    new URL(`../fixtures/certs/${name}.pem`, import.meta.url),
    "utf8",
  );
}

export function certificateBody(name: CertificateName): string {
  return certificatePem(name).replace(/-----[^-]+-----|\s/g, "");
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
  user?: string;
}

const SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

function signature(reference: string, o: ResponseOptions): string {
  return `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="${o.signatureAlgorithm ?? SHA256}"/><ds:Reference URI="#${reference}"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>aHVzaC1kaWdlc3Q=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>aHVzaC1zaWduYXR1cmU=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certificateBody(o.certificate ?? "current")}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`;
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
      ? `<saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="${o.issueInstant.toISOString()}"><saml:Issuer>${o.assertionIssuer ?? issuer}</saml:Issuer>${o.signed === false ? "" : signature("_assertion1", o)}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${user}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${o.recipient ?? o.destination}"${inResponseTo}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">${o.audience === "" ? "" : `<saml:AudienceRestriction><saml:Audience>${o.audience ?? "https://app.sp.test/saml"}</saml:Audience></saml:AudienceRestriction>`}</saml:Conditions><saml:AuthnStatement AuthnInstant="${o.issueInstant.toISOString()}" SessionIndex="_hush-session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>Hush Projects</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`
      : "";
  return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response1" Version="2.0" IssueInstant="${o.issueInstant.toISOString()}" Destination="${o.destination}"${inResponseTo}><saml:Issuer>${issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}">${o.subStatus ? `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${o.subStatus}"/>` : ""}</samlp:StatusCode>${o.statusMessage ? `<samlp:StatusMessage>${o.statusMessage}</samlp:StatusMessage>` : ""}</samlp:Status>${assertion}</samlp:Response>`;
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
