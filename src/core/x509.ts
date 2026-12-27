import { fromBase64, sha256, toHex, utf8 } from "./encoding.ts";

export interface Certificate {
  subject: string;
  issuer: string;
  notBefore: number;
  notAfter: number;
  /** SHA-256 of the DER bytes, lower-case hex. */
  fingerprint: string;
}

export class CertificateError extends Error {}

interface Der {
  tag: number;
  bytes: Uint8Array;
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
  return { node: { tag, bytes: bytes.subarray(at, end) }, end };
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
  const [, , issuer, validity, subject] = fields;
  if (!issuer || !validity || !subject)
    throw new CertificateError("Not a certificate");
  const [from, to] = readAll(validity.bytes);
  if (!from || !to) throw new CertificateError("Not a certificate");
  return {
    subject: readName(subject),
    issuer: readName(issuer),
    notBefore: readTime(from),
    notAfter: readTime(to),
    fingerprint: toHex(await sha256(der)),
  };
}

/** Finds certificates in pasted text: PEM blocks, metadata XML, or bare base64. */
export async function parseCertificates(text: string): Promise<Certificate[]> {
  const blocks = [
    ...text.matchAll(
      /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g,
    ),
    ...text.matchAll(/<(?:[\w.-]+:)?X509Certificate(?:\s[^>]*)?>([^<]+)</g),
  ].map((m) => m[1] ?? "");
  const found: Certificate[] = [];
  for (const block of blocks.length > 0 ? blocks : [text]) {
    const certificate = await parseCertificate(block);
    if (!found.some((c) => c.fingerprint === certificate.fingerprint))
      found.push(certificate);
  }
  return found;
}
