import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonicalize } from "../../src/core/c14n.ts";
import { Masker, maskTrace } from "../../src/core/mask.ts";
import { verifySignatures } from "../../src/core/signature.ts";
import type { Trace } from "../../src/core/trace.ts";
import { parseCertificates } from "../../src/core/x509.ts";
import { parseXml, type XmlElement } from "../../src/core/xml.ts";
import { createSigner, type SignerOptions } from "../support/pki.ts";
import {
  certificatePem,
  idpSigner,
  type ResponseOptions,
  type SignOptions,
  samlResponse,
  signElement,
  toPost,
} from "../support/saml.ts";
import { ACS, check, NOW, samlLogin } from "../support/traces.ts";

function vectors<T>(name: string): T[] {
  const url = new URL(`../fixtures/signatures/${name}.json`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as T[];
}

function find(element: XmlElement, local: string): XmlElement | undefined {
  if (element.local === local) return element;
  for (const c of element.children) {
    const found = find(c, local);
    if (found) return found;
  }
  return undefined;
}

interface Canonical {
  name: string;
  xml: string;
  element: string;
  inclusive: string[];
  comments: boolean;
  canonical: string;
}

for (const v of vectors<Canonical>("canonical")) {
  test(`canonical form equals libxml2's: ${v.name}`, () => {
    const element = find(parseXml(v.xml), v.element);
    assert.ok(element);
    assert.equal(canonicalize(element, v), v.canonical);
  });
}

test("#default in a PrefixList stands for the default namespace", () => {
  const e = parseXml(`<a:e xmlns="urn:d" xmlns:a="urn:a"><a:f/></a:e>`);
  assert.equal(
    canonicalize(e, { inclusive: ["#default"] }),
    `<a:e xmlns="urn:d" xmlns:a="urn:a"><a:f></a:f></a:e>`,
  );
  assert.equal(canonicalize(e), `<a:e xmlns:a="urn:a"><a:f></a:f></a:e>`);
});

test("refuses to write a prefix that is not declared", () => {
  assert.throws(() => canonicalize(parseXml("<a><b:c/></a>")), /no namespace/);
});

interface Signed {
  name: string;
  count: number;
  message: string;
}

for (const v of vectors<Signed>("signed")) {
  const xml = Buffer.from(v.message, "base64").toString();
  test(`verifies a message signed by signxml: ${v.name}`, async () => {
    const { checks, uncovered } = await verifySignatures(parseXml(xml));
    assert.equal(checks.length, v.count);
    assert.equal(uncovered.length, 0);
    for (const c of checks) {
      assert.deepEqual(
        [c.enveloped, c.digest, c.value, c.reasons],
        [true, true, true, []],
      );
    }
  });

  test(`notices one changed letter: ${v.name}`, async () => {
    const changed = parseXml(xml.replace("ada@", "adb@"));
    const { checks } = await verifySignatures(changed);
    assert.ok(checks.every((c) => c.digest === false && c.value === true));
  });
}

const response = (o: Partial<ResponseOptions> = {}) =>
  samlResponse({
    inResponseTo: "_request1",
    destination: ACS,
    issueInstant: new Date(NOW + 1500),
    ...o,
  });

/** A login whose response is exactly this XML. */
function loginWith(xml: string): Trace {
  const login = samlLogin();
  const message = login.events[1]?.params[0];
  assert.ok(message);
  message.value = toPost(xml);
  return login;
}

const signed = (options: SignOptions = {}) =>
  signElement(response({ signed: false }), "_assertion1", options);

const trusted = () => parseCertificates(certificatePem("current"));

test("a valid signature says how far the proof goes", async () => {
  const alone = (await check(loginWith(response()))).get(
    "saml-signature-check",
  );
  assert.equal(alone?.severity, "ok");
  assert.match(alone?.detail ?? "", /does not show who signed it/);
  const known = await check(loginWith(response()), await trusted());
  assert.match(
    known.get("saml-signature-check")?.detail ?? "",
    /the certificate you expect/,
  );
  assert.equal(known.get("saml-certificate-mismatch")?.severity, "ok");
});

test("a changed assertion is told apart from a wrong key", async () => {
  const xml = response({ user: "ada" });
  const changed = await check(loginWith(xml.replace(">ada<", ">bob<")));
  const digest = changed.get("saml-signature-check");
  assert.equal(digest?.severity, "problem");
  assert.match(digest?.title ?? "", /content of the assertion was changed/);
  assert.match(digest?.detail ?? "", /signature value itself is intact/);

  const other = await check(
    loginWith(signed({ certificates: [idpSigner("rotated").body] })),
  );
  const value = other.get("saml-signature-check");
  assert.equal(value?.severity, "problem");
  assert.match(value?.title ?? "", /does not match the certificate/);
  assert.match(value?.detail ?? "", /still has the digest/);
});

test("a changed digest value breaks the signature value", async () => {
  const xml = response({ user: "ada" });
  const forged = signElement(
    response({ user: "bob", signed: false }),
    "_assertion1",
  );
  const digest = (text: string) =>
    /<ds:DigestValue>[^<]+/.exec(text)?.[0] ?? "";
  const mixed = xml
    .replace(">ada<", ">bob<")
    .replace(digest(xml), digest(forged));
  const finding = (await check(loginWith(mixed))).get("saml-signature-check");
  assert.match(finding?.title ?? "", /does not match the certificate/);
});

test("reports who signed when it is not the expected certificate", async () => {
  // The message names the expected certificate first, but another key made the signature.
  const xml = signed({
    signer: idpSigner("rotated"),
    certificates: [idpSigner("current").body, idpSigner("rotated").body],
  });
  const findings = await check(loginWith(xml), await trusted());
  const finding = findings.get("saml-certificate-mismatch");
  assert.equal(finding?.severity, "problem");
  assert.match(
    finding?.detail ?? "",
    /was made with .*signing 2027.*you expect .*signing 2026/,
  );
  assert.doesNotMatch(
    findings.get("saml-signature-check")?.detail ?? "",
    /the certificate you expect:/,
  );
});

test("a message without a certificate is checked with the expected one", async () => {
  const login = loginWith(signed({ certificates: [] }));
  const without = (await check(login)).get("saml-signature-check");
  assert.equal(without?.severity, "info");
  assert.match(without?.title ?? "", /only partly checked/);
  assert.match(without?.detail ?? "", /no certificate/);
  const findings = await check(login, await trusted());
  assert.equal(findings.get("saml-signature-check")?.severity, "ok");
  assert.equal(findings.get("saml-certificate-mismatch")?.severity, "ok");
});

const signer = (key: SignerOptions["key"]) =>
  createSigner({
    name: "other key",
    from: new Date("2026-01-01"),
    until: new Date("2036-01-01"),
    ...(key && { key }),
  });
const MORE = "http://www.w3.org/2001/04/xmldsig-more#";
const INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

const notChecked: [string, () => string, RegExp][] = [
  [
    "SHA-1 signature",
    () => signed({ algorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }),
    /signature algorithm .*#rsa-sha1 is not supported.*digest algorithm .*#sha1/,
  ],
  [
    "ECDSA-SHA512",
    () => signed({ signer: signer("P-256"), algorithm: `${MORE}ecdsa-sha512` }),
    /signature algorithm .*#ecdsa-sha512 is not supported/,
  ],
  [
    "RSA-PSS",
    () =>
      signed().replace(
        `${MORE}rsa-sha256`,
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
      ),
    /sha256-rsa-MGF1 is not supported/,
  ],
  [
    "inclusive canonicalisation of SignedInfo",
    () => signed({ canonicalization: INCLUSIVE }),
    /canonicalisation .*REC-xml-c14n-20010315 is not supported/,
  ],
  [
    "inclusive canonicalisation of the content",
    () => signed({ transforms: [ENVELOPED, INCLUSIVE] }),
    /transform .*REC-xml-c14n-20010315 is not supported/,
  ],
  [
    "XSLT",
    () =>
      signed({
        transforms: ["http://www.w3.org/TR/1999/REC-xslt-19991116", EXCLUSIVE],
      }),
    /transform .*xslt-19991116 is not supported/,
  ],
  [
    "no canonicalisation of the content",
    () => signed({ transforms: [ENVELOPED] }),
    /no exclusive canonicalisation/,
  ],
  [
    "transforms in another order",
    () => signed({ transforms: [EXCLUSIVE, ENVELOPED] }),
    /order of transforms|no exclusive canonicalisation/,
  ],
  [
    "a key that does not go with the algorithm",
    () => signed({ certificates: [signer("P-256").body] }),
    /elliptic curve key/,
  ],
  [
    "an unknown kind of key",
    () => signed({ certificates: [signer("ed25519").body] }),
    /key type 1\.3\.101\.112/,
  ],
  [
    "two references",
    () => signed().replace(/<ds:Reference .*<\/ds:Reference>/, (m) => m + m),
    /more than one Reference/,
  ],
  [
    "a reference to the whole document",
    () => signed().replace('URI="#_assertion1"', 'URI=""'),
    /whole document/,
  ],
  [
    "an XPointer",
    () =>
      signed().replace(
        'URI="#_assertion1"',
        `URI="#xpointer(id('_assertion1'))"`,
      ),
    /xpointer.* is not supported/,
  ],
  [
    "a prefix that is not declared",
    () => signed().replace("Hush Projects", "<x:y/>"),
    /not well-formed/,
  ],
];
for (const [name, xml, detail] of notChecked) {
  test(`never guesses: ${name}`, async () => {
    const finding = (await check(loginWith(xml()))).get("saml-signature-check");
    assert.match(finding?.title ?? "", /not checked|partly checked|match/);
    assert.notEqual(finding?.severity, "ok");
    assert.match(finding?.detail ?? "", detail);
  });
}

test("verifies ECDSA signatures", async () => {
  for (const curve of ["P-256", "P-384", "P-521"] as const) {
    const xml = signed({
      signer: signer(curve),
      algorithm: `${MORE}ecdsa-sha256`,
    });
    const { checks } = await verifySignatures(parseXml(xml));
    assert.equal(checks[0]?.value, true, curve);
  }
});

/** Shapes of signature wrapping: a genuine signed assertion next to one that nobody signed. */
const genuine = () => response();
const assertionOf = (xml: string) =>
  /<saml:Assertion .*<\/saml:Assertion>/s.exec(xml)?.[0] ?? "";
const evil = (inside = "") =>
  assertionOf(response({ signed: false, user: "mallory" }))
    .replace("_assertion1", "_evil")
    .replace("</saml:Assertion>", `${inside}</saml:Assertion>`);
const wrapped: [string, () => string][] = [
  [
    "an unsigned assertion before the signed one",
    () => genuine().replace("<saml:Assertion ", (m) => evil() + m),
  ],
  [
    "the signed assertion inside an unsigned one",
    () => {
      const xml = genuine();
      return xml.replace(assertionOf(xml), () => evil(assertionOf(xml)));
    },
  ],
  [
    "an unsigned assertion that carries the signature of a hidden one",
    () => {
      const xml = genuine();
      const original = assertionOf(xml);
      const signature =
        /<ds:Signature .*<\/ds:Signature>/s.exec(original)?.[0] ?? "";
      const bare = original.replace(signature, "");
      const holder = signature.replace(
        "</ds:Signature>",
        `<ds:Object>${bare}</ds:Object></ds:Signature>`,
      );
      return xml.replace(original, () => evil(holder));
    },
  ],
  [
    "an unsigned assertion hidden in the signature",
    () =>
      genuine().replace(
        "</ds:Signature>",
        () => `<ds:Object>${evil()}</ds:Object></ds:Signature>`,
      ),
  ],
  [
    "two elements with the signed ID",
    () => {
      const twin = evil().replace("_evil", "_assertion1");
      return genuine().replace("<saml:Assertion ", (m) => twin + m);
    },
  ],
];
for (const [name, xml] of wrapped) {
  test(`warns about signature wrapping: ${name}`, async () => {
    const findings = await check(loginWith(xml()), await trusted());
    const finding = findings.get("saml-signature-coverage");
    assert.equal(finding?.severity, "warning");
    assert.match(finding?.detail ?? "", /wrapping/);
  });
}

test("a signed response covers its assertions, and advice is left alone", async () => {
  const both = await check(
    loginWith(response({ sign: ["response"], user: "ada" })),
  );
  assert.equal(both.has("saml-signature-coverage"), false);
  assert.match(
    both.get("saml-signature-check")?.title ?? "",
    /signature on the response is valid/,
  );
  const advice = signElement(
    response({ signed: false }).replace(
      "</saml:Conditions>",
      () => `</saml:Conditions><saml:Advice>${evil()}</saml:Advice>`,
    ),
    "_assertion1",
  );
  assert.equal(
    (await check(loginWith(advice))).has("saml-signature-coverage"),
    false,
  );
});

test("a decoded copy and other encodings are not checked", async () => {
  const login = loginWith(response());
  const event = login.events[1];
  assert.ok(event);
  event.decoded = { SAMLResponse: response() };
  const copy = (await check(login)).get("saml-signature-check");
  assert.equal(copy?.severity, "info");
  assert.match(copy?.detail ?? "", /decoded copy/);
  for (const [prolog, detail] of [
    [`<?xml version="1.1"?>`, /XML 1\.1/],
    [`<?xml version="1.0" encoding="ISO-8859-1"?>`, /encoding/],
  ] as const) {
    const xml = prolog + response({ user: "Zoë" });
    const finding = (await check(loginWith(xml))).get("saml-signature-check");
    assert.equal(finding?.severity, "info");
    assert.match(finding?.detail ?? "", detail);
  }
});

test("a masked trace keeps the results but not the signature value", async () => {
  const xml = response();
  const value = /<ds:SignatureValue>([^<]+)/.exec(xml)?.[1] ?? "";
  const login = loginWith(xml);
  const findings = [...(await check(login)).values()];
  const json = JSON.stringify(await maskTrace(login, findings, new Masker()));
  assert.ok(value.length > 300);
  assert.equal(json.includes(value), false);
  assert.match(json, /The signature on the assertion is valid/);
});
