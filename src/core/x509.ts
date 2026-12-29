import { fromBase64, sha256, toHex, utf8 } from "./encoding.ts";
import { attr, child, children, parseXml, type XmlElement } from "./xml.ts";

export interface Certificate {
  subject: string;
  issuer: string;
  notBefore: number;
  notAfter: number;
  /** SHA-256 of the DER bytes, lower-case hex. */
  fingerprint: string;
  publicKey: PublicKey;
}

export interface PublicKey {
  /** What the key is for, or the object identifier when it is not known here. */
  type: "RSA" | "P-256" | "P-384" | "P-521" | { unknown: string };
  /** SubjectPublicKeyInfo, as Web Crypto imports it. */
  spki: Uint8Array<ArrayBuffer>;
}

export class CertificateError extends Error {}

interface Der {
  tag: number;
  bytes: Uint8Array;
  /** The same with its tag and length. */
  whole: Uint8Array;
}

function readDer(bytes: Uint8Array, start: number): { node: Der; end: number } {
  const tag = bytes[start];
  const first = bytes[start + 1];
  if (tag === undefined || first === undefined)
    throw new CertificateError("Unexpected end");
  let length = first;
  let at = start + 2;
  if (first >= 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4)
      throw new CertificateError("Unsupported length");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (bytes[at++] ?? 0);
  }
  const end = at + length;
  if (end > bytes.length) throw new CertificateError("Unexpected end");
  const node = {
    tag,
    bytes: bytes.subarray(at, end),
    whole: bytes.subarray(start, end),
  };
  return { node, end };
}

function readAll(bytes: Uint8Array): Der[] {
  const nodes: Der[] = [];
  for (let at = 0; at < bytes.length; ) {
    const { node, end } = readDer(bytes, at);
    nodes.push(node);
    at = end;
  }
  return nodes;
}

const NAMES: Record<string, string> = {
  "550403": "CN",
  "550406": "C",
  "550407": "L",
  "550408": "ST",
  "55040a": "O",
  "55040b": "OU",
};

const RSA = "2a864886f70d010101";
const EC = "2a8648ce3d0201";
const CURVES: Record<string, "P-256" | "P-384" | "P-521"> = {
  "2a8648ce3d030107": "P-256",
  "2b81040022": "P-384",
  "2b81040023": "P-521",
};

/** Writes the bytes of an object identifier with dots. */
function dotted(bytes: Uint8Array): string {
  const parts: number[] = [];
  let value = 0;
  for (const byte of bytes) {
    value = value * 128 + (byte & 0x7f);
    if (byte < 0x80) {
      parts.push(value);
      value = 0;
    }
  }
  const first = parts.shift() ?? 0;
  const root = Math.min(2, Math.floor(first / 40));
  return [root, first - root * 40, ...parts].join(".");
}

function readPublicKey(node: Der): PublicKey {
  const algorithm = readAll(node.bytes)[0];
  const [oid, parameters] = algorithm ? readAll(algorithm.bytes) : [];
  if (!oid) throw new CertificateError("Not a certificate");
  const name = toHex(oid.bytes);
  const curve =
    name === EC && parameters ? CURVES[toHex(parameters.bytes)] : undefined;
  const type = name === RSA ? "RSA" : curve;
  return {
    type: type ?? {
      unknown: dotted(name === EC && parameters ? parameters.bytes : oid.bytes),
    },
    spki: new Uint8Array(node.whole),
  };
}

function readText(node: Der): string {
  if (node.tag === 0x1e) {
    let out = "";
    for (let i = 0; i + 1 < node.bytes.length; i += 2) {
      out += String.fromCharCode(
        ((node.bytes[i] ?? 0) << 8) | (node.bytes[i + 1] ?? 0),
      );
    }
    return out;
  }
  try {
    return utf8(node.bytes);
  } catch {
    return Array.from(node.bytes, (b) => String.fromCharCode(b)).join("");
  }
}

function readName(node: Der): string {
  const parts: string[] = [];
  for (const set of readAll(node.bytes)) {
    for (const pair of readAll(set.bytes)) {
      const [oid, value] = readAll(pair.bytes);
      const label = oid && NAMES[toHex(oid.bytes)];
      if (label && value) parts.push(`${label}=${readText(value)}`);
    }
  }
  return parts.join(", ");
}

function readTime(node: Der): number {
  const text = readText(node);
  const match = /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(
    text,
  );
  if (!match) throw new CertificateError("Unsupported date");
  const [, y = "", mo, d, h, mi, s] = match;
  const year =
    y.length === 4 ? Number(y) : Number(y) + (Number(y) < 50 ? 2000 : 1900);
  return Date.UTC(
    year,
    Number(mo) - 1,
    Number(d),
    Number(h),
    Number(mi),
    Number(s),
  );
}

/** Reads a certificate from base64 DER, with or without PEM markers. */
export async function parseCertificate(text: string): Promise<Certificate> {
  let der: Uint8Array<ArrayBuffer>;
  try {
    der = fromBase64(text.replace(/-----(BEGIN|END) CERTIFICATE-----/g, ""));
  } catch {
    throw new CertificateError("The certificate is not base64");
  }
  const outer = readDer(der, 0).node;
  if (outer.tag !== 0x30) throw new CertificateError("Not a certificate");
  const tbs = readAll(outer.bytes)[0];
  if (tbs?.tag !== 0x30) throw new CertificateError("Not a certificate");
  const fields = readAll(tbs.bytes);
  if (fields[0]?.tag === 0xa0) fields.shift();
  const [, , issuer, validity, subject, key] = fields;
  if (!issuer || !validity || !subject || !key)
    throw new CertificateError("Not a certificate");
  const [from, to] = readAll(validity.bytes);
  if (!from || !to) throw new CertificateError("Not a certificate");
  return {
    subject: readName(subject),
    issuer: readName(issuer),
    notBefore: readTime(from),
    notAfter: readTime(to),
    fingerprint: toHex(await sha256(der)),
    publicKey: readPublicKey(key),
  };
}

const MD = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS = "http://www.w3.org/2000/09/xmldsig#";

/**
 * The signing certificates of the identity providers in SAML metadata. Encryption certificates, those
 * of service providers and the one that signed the metadata do not sign logins.
 */
function metadataBlocks(text: string): string[] {
  if (!text.trimStart().startsWith("<")) return [];
  const blocks: string[] = [];
  const visit = (element: XmlElement): void => {
    if (element.ns === MD && element.local === "IDPSSODescriptor") {
      for (const key of children(element, MD, "KeyDescriptor")) {
        if (attr(key, "use") === "encryption") continue;
        for (const data of children(child(key, DS, "KeyInfo"), DS, "X509Data"))
          for (const node of children(data, DS, "X509Certificate"))
            blocks.push(node.text);
      }
    } else element.children.forEach(visit);
  };
  try {
    visit(parseXml(text));
  } catch {
    // Part of a metadata file: the search for certificates below still works.
  }
  return blocks;
}

/** Finds certificates in pasted text: PEM blocks, metadata XML, or bare base64. */
export async function parseCertificates(text: string): Promise<Certificate[]> {
  const fromMetadata = metadataBlocks(text);
  const anywhere = [
    ...text.matchAll(
      /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g,
    ),
    ...text.matchAll(/<(?:[\w.-]+:)?X509Certificate(?:\s[^>]*)?>([^<]+)</g),
  ].map((m) => m[1] ?? "");
  const blocks = fromMetadata.length > 0 ? fromMetadata : anywhere;
  const found: Certificate[] = [];
  for (const block of blocks.length > 0 ? blocks : [text]) {
    const certificate = await parseCertificate(block);
    if (!found.some((c) => c.fingerprint === certificate.fingerprint))
      found.push(certificate);
  }
  return found;
}
