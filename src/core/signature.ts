import { CanonicalError, canonicalize } from "./c14n.ts";
import { fromBase64 } from "./encoding.ts";
import { type Certificate, parseCertificate } from "./x509.ts";
import { attr, child, children, type XmlElement } from "./xml.ts";

/**
 * Checks the XML signatures of a captured SAML response. It only reads: nothing here can sign.
 * Anything outside the listed algorithms is reported by name as not checked.
 */

const DS = "http://www.w3.org/2000/09/xmldsig#";
const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = `${DS}enveloped-signature`;

const DIGESTS: Record<string, string> = {
  "http://www.w3.org/2001/04/xmlenc#sha256": "SHA-256",
  "http://www.w3.org/2001/04/xmldsig-more#sha384": "SHA-384",
  "http://www.w3.org/2001/04/xmlenc#sha512": "SHA-512",
};

const MORE = "http://www.w3.org/2001/04/xmldsig-more#";
const METHODS: Record<string, { key: "RSA" | "EC"; hash: string }> = {
  [`${MORE}rsa-sha256`]: { key: "RSA", hash: "SHA-256" },
  [`${MORE}rsa-sha384`]: { key: "RSA", hash: "SHA-384" },
  [`${MORE}rsa-sha512`]: { key: "RSA", hash: "SHA-512" },
  [`${MORE}ecdsa-sha256`]: { key: "EC", hash: "SHA-256" },
};

/** Why a signature cannot be judged. The message completes "It was not checked: ...". */
class NotChecked extends Error {}

export interface SignatureCheck {
  /** The element that the signature refers to. Undefined when it could not be found. */
  target?: XmlElement;
  /** True when the signature sits directly inside the element it refers to, as SAML requires. */
  enveloped: boolean;
  /** Whether the content still has the digest that was signed. Undefined when not checked. */
  digest?: boolean;
  /** Whether the signature value fits a key. Undefined when not checked. */
  value?: boolean;
  /** The certificate whose key made the signature. */
  signer?: Certificate;
  /** True when the signer is one of the expected certificates. */
  expected: boolean;
  /** What was not checked, and why. */
  reasons: string[];
}

export interface ResponseSignatures {
  checks: SignatureCheck[];
  /** Assertions, wherever they are in the message, that no signature covers. */
  uncovered: XmlElement[];
}

function only(parent: XmlElement, local: string): XmlElement {
  const [found, second] = children(parent, DS, local);
  if (!found) throw new NotChecked(`the signature has no ${local}`);
  if (second) throw new NotChecked(`the signature has more than one ${local}`);
  return found;
}

function algorithmOf(element: XmlElement): string {
  return attr(element, "Algorithm") ?? "";
}

function named(uri: string): string {
  return uri === "" ? "(none given)" : uri;
}

/** Reads the PrefixList of an exclusive canonicalisation element. */
function prefixList(element: XmlElement): string[] {
  const list = child(element, EXCLUSIVE, "InclusiveNamespaces");
  return (attr(list, "PrefixList") ?? "").split(/\s+/).filter(Boolean);
}

function canonical(
  ...args: Parameters<typeof canonicalize>
): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(canonicalize(...args));
}

function decode(element: XmlElement): Uint8Array<ArrayBuffer> {
  try {
    return fromBase64(element.text);
  } catch {
    throw new NotChecked(`the ${element.local} is not base64`);
  }
}

const ID_NAMES = new Set(["ID", "Id", "id", "xml:id"]);

function walk(
  element: XmlElement,
  visit: (element: XmlElement, path: XmlElement[]) => void,
  path: XmlElement[] = [],
): void {
  visit(element, path);
  for (const c of element.children) walk(c, visit, [...path, element]);
}

function findTarget(root: XmlElement, reference: XmlElement): XmlElement {
  const uri = attr(reference, "URI");
  if (uri === undefined)
    throw new NotChecked("the signature does not name the element it is for");
  if (uri === "") return root;
  if (!uri.startsWith("#") || uri.length === 1 || uri.startsWith("#xpointer("))
    throw new NotChecked(`the reference ${uri} is not supported`);
  const found: XmlElement[] = [];
  walk(root, (element) => {
    if (
      element.attributes.some(
        (a) => ID_NAMES.has(a.name) && a.value === uri.slice(1),
      )
    )
      found.push(element);
  });
  const [target, second] = found;
  if (!target)
    throw new NotChecked(
      "the element that the signature names is not in the message",
    );
  if (second)
    throw new NotChecked(
      "the signature names an ID that more than one element has, so apps can disagree about what was signed",
    );
  return target;
}

async function checkDigest(
  signature: XmlElement,
  reference: XmlElement,
  target: XmlElement,
): Promise<boolean> {
  const method = algorithmOf(only(reference, "DigestMethod"));
  const hash = DIGESTS[method];
  if (!hash)
    throw new NotChecked(
      `the digest algorithm ${named(method)} is not supported`,
    );
  const [list, second] = children(reference, DS, "Transforms");
  const transforms = second ? [] : children(list, DS, "Transform");
  const names = transforms.map(algorithmOf);
  const strange = names.find((n) => n !== ENVELOPED && !isExclusive(n));
  if (strange !== undefined)
    throw new NotChecked(`the transform ${named(strange)} is not supported`);
  const last = transforms.at(-1);
  if (!last || !isExclusive(algorithmOf(last)))
    throw new NotChecked(
      "the signed content has no exclusive canonicalisation, and the inclusive kind is not supported",
    );
  if (names.length > 2 || (names.length === 2 && names[0] !== ENVELOPED))
    throw new NotChecked("this order of transforms is not supported");
  // A reference by ID leaves comments out, even with the "WithComments" algorithm.
  const bytes = canonical(target, {
    inclusive: prefixList(last),
    without: names.length === 2 ? signature : undefined,
  });
  const actual = new Uint8Array(await crypto.subtle.digest(hash, bytes));
  const wanted = decode(only(reference, "DigestValue"));
  return (
    actual.length === wanted.length && actual.every((b, i) => b === wanted[i])
  );
}

function isExclusive(uri: string): boolean {
  return uri === EXCLUSIVE || uri === `${EXCLUSIVE}WithComments`;
}

async function verifyWith(
  certificate: Certificate,
  method: { key: "RSA" | "EC"; hash: string },
  value: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  const { type, spki } = certificate.publicKey;
  if (typeof type === "object")
    throw new NotChecked(`the key type ${type.unknown} is not supported`);
  if ((type === "RSA") !== (method.key === "RSA"))
    throw new NotChecked(
      `the certificate holds ${type === "RSA" ? "an RSA" : "an elliptic curve"} key, which does not go with the signature algorithm`,
    );
  const algorithm =
    type === "RSA"
      ? { name: "RSASSA-PKCS1-v1_5", hash: method.hash }
      : { name: "ECDSA", namedCurve: type, hash: method.hash };
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("spki", spki, algorithm, false, [
      "verify",
    ]);
  } catch {
    throw new NotChecked("the browser cannot use the key in the certificate");
  }
  return crypto.subtle.verify(algorithm, key, value, data);
}

async function checkValue(
  signature: XmlElement,
  info: XmlElement,
  expected: Certificate[],
): Promise<Pick<SignatureCheck, "value" | "signer" | "expected">> {
  const method = algorithmOf(only(info, "SignatureMethod"));
  const supported = METHODS[method];
  if (!supported)
    throw new NotChecked(
      `the signature algorithm ${named(method)} is not supported`,
    );
  const canonicalization = only(info, "CanonicalizationMethod");
  const form = algorithmOf(canonicalization);
  if (!isExclusive(form))
    throw new NotChecked(
      `the canonicalisation ${named(form)} is not supported`,
    );
  const data = canonical(info, {
    inclusive: prefixList(canonicalization),
    comments: form !== EXCLUSIVE,
  });
  const value = decode(only(signature, "SignatureValue"));

  const embedded: Certificate[] = [];
  for (const holder of children(
    child(signature, DS, "KeyInfo"),
    DS,
    "X509Data",
  ))
    for (const node of children(holder, DS, "X509Certificate"))
      try {
        embedded.push(await parseCertificate(node.text));
      } catch {
        // The certificate checks report it.
      }
  if (embedded.length + expected.length === 0)
    throw new NotChecked(
      "the message has no certificate to check it with. Paste the one your app trusts below",
    );
  let problem: unknown;
  let tried = false;
  for (const [index, certificate] of [...expected, ...embedded].entries()) {
    try {
      const fits = await verifyWith(certificate, supported, value, data);
      tried = true;
      if (fits)
        return {
          value: true,
          signer: certificate,
          expected: index < expected.length,
        };
    } catch (error) {
      problem = error;
    }
  }
  if (!tried) throw problem;
  return { value: false, expected: false };
}

async function checkSignature(
  root: XmlElement,
  signature: XmlElement,
  parent: XmlElement | undefined,
  expected: Certificate[],
): Promise<SignatureCheck> {
  const result: SignatureCheck = {
    enveloped: false,
    expected: false,
    reasons: [],
  };
  const attempt = async (part: () => Promise<void>): Promise<void> => {
    try {
      await part();
    } catch (error) {
      if (error instanceof NotChecked) result.reasons.push(error.message);
      else if (error instanceof CanonicalError)
        result.reasons.push(`the XML is not well-formed, ${error.message}`);
      else throw error;
    }
  };
  await attempt(async () => {
    const info = only(signature, "SignedInfo");
    await attempt(async () => {
      Object.assign(result, await checkValue(signature, info, expected));
    });
    const reference = only(info, "Reference");
    const target = findTarget(root, reference);
    result.target = target;
    result.enveloped = target === parent;
    if (attr(reference, "URI") === "")
      throw new NotChecked(
        "the signature is for the whole document and not for an ID, which SAML does not allow",
      );
    result.digest = await checkDigest(signature, reference, target);
  });
  return result;
}

export async function verifySignatures(
  root: XmlElement,
  expected: Certificate[] = [],
): Promise<ResponseSignatures> {
  const signatures: { element: XmlElement; parent: XmlElement | undefined }[] =
    [];
  const assertions: { element: XmlElement; path: XmlElement[] }[] = [];
  walk(root, (element, path) => {
    if (element.ns === DS && element.local === "Signature")
      signatures.push({ element, parent: path.at(-1) });
    // Advice holds assertions that support the outer one and are not a login by themselves.
    else if (
      element.ns === SAML &&
      element.local === "Assertion" &&
      !path.some((p) => p.ns === SAML && p.local === "Advice")
    )
      assertions.push({ element, path });
  });
  const checks: SignatureCheck[] = [];
  const covered = new Set<XmlElement>();
  for (const { element, parent } of signatures) {
    const check = await checkSignature(root, element, parent, expected);
    checks.push(check);
    if (!check.target || !check.enveloped) continue;
    for (const assertion of assertions) {
      const chain = [...assertion.path, assertion.element];
      // The signature itself is not part of what it signs, so an assertion hidden in it is not either.
      if (chain.includes(check.target) && !chain.includes(element))
        covered.add(assertion.element);
    }
  }
  return {
    checks,
    uncovered: assertions.map((a) => a.element).filter((a) => !covered.has(a)),
  };
}
