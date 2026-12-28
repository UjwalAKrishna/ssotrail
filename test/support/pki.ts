import {
  generateKeyPairSync,
  type KeyObject,
  type SignKeyObjectInput,
  sign,
} from "node:crypto";

/**
 * Key pairs and self-signed certificates for the tests. They are made in memory on first use and are
 * gone when the process ends, so no private key is ever stored.
 */
export interface Signer {
  privateKey: KeyObject;
  /** Base64 of the DER certificate, as X509Certificate carries it. */
  body: string;
  pem: string;
}

export interface SignerOptions {
  name: string;
  from: Date;
  until: Date;
  key?: "rsa" | "P-256" | "P-384" | "P-521" | "ed25519";
}

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const length =
    body.length < 0x80
      ? [body.length]
      : body.length < 0x100
        ? [0x81, body.length]
        : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

const hex = (text: string) => Buffer.from(text, "hex");
const sequence = (...parts: Uint8Array[]) => der(0x30, ...parts);
/** sha256WithRSAEncryption, and ecdsa-with-SHA256. */
const RSA_SHA256 = sequence(der(6, hex("2a864886f70d01010b")), der(5));
const ECDSA_SHA256 = sequence(der(6, hex("2a8648ce3d040302")));

function name(organisation: string, common: string): Buffer {
  const part = (oid: string, text: string) =>
    der(0x31, sequence(der(6, hex(oid)), der(0x0c, Buffer.from(text))));
  return sequence(part("55040a", organisation), part("550403", common));
}

function time(date: Date): Buffer {
  const text = date.toISOString().replace(/[-:T]|\.\d+/g, "");
  return der(0x18, Buffer.from(text));
}

function keyPair(kind: SignerOptions["key"]) {
  if (kind === "ed25519") return generateKeyPairSync("ed25519");
  if (kind?.startsWith("P-"))
    return generateKeyPairSync("ec", { namedCurve: kind });
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

export function createSigner(o: SignerOptions): Signer {
  const { privateKey, publicKey } = keyPair(o.key);
  const algorithm =
    privateKey.asymmetricKeyType === "ec" ? ECDSA_SHA256 : RSA_SHA256;
  const subject = name("Fake IdP TEST ONLY", o.name);
  const content = sequence(
    der(0xa0, der(2, hex("02"))),
    der(2, hex("01")),
    algorithm,
    subject,
    sequence(time(o.from), time(o.until)),
    subject,
    publicKey.export({ type: "spki", format: "der" }),
  );
  const digest = privateKey.asymmetricKeyType === "ed25519" ? null : "sha256";
  const signature = sign(digest, content, privateKey);
  const body = sequence(
    content,
    algorithm,
    der(3, hex("00"), signature),
  ).toString("base64");
  const lines = body.match(/.{1,64}/g)?.join("\n");
  return {
    privateKey,
    body,
    pem: `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`,
  };
}

/** The raw signature value that XML Signature wants: r and s joined for elliptic curves. */
export function signBytes(signer: Signer, hash: string, data: string): string {
  const input: SignKeyObjectInput = {
    key: signer.privateKey,
    dsaEncoding: "ieee-p1363",
  };
  const digest =
    signer.privateKey.asymmetricKeyType === "ed25519" ? null : hash;
  return sign(digest, Buffer.from(data), input).toString("base64");
}
