import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { deflateRawSync } from "node:zlib";
import { fromBase64, inflateRaw } from "../../src/core/encoding.ts";
import { decodeJwt } from "../../src/core/jwt.ts";
import {
  decodeSamlParam,
  parseTime,
  readSamlMessage,
} from "../../src/core/saml.ts";
import { parseCertificate, parseCertificates } from "../../src/core/x509.ts";
import {
  authnRequest,
  certificatePem,
  jwt,
  samlResponse,
  toPost,
  toRedirect,
} from "../support/saml.ts";

const request = authnRequest({
  id: "_1",
  issuer: "https://sp.test",
  acsUrl: "https://sp.test/acs",
  destination: "https://idp.test/sso",
});

test("decodes both SAML bindings, whatever the content says", async () => {
  assert.equal(await decodeSamlParam(toPost(request)), request);
  assert.equal(await decodeSamlParam(toRedirect(request)), request);
  assert.equal(
    await decodeSamlParam(toPost(request).replace(/.{76}/g, "$&\r\n")),
    request,
  );
});

test("rejects values that are not base64 and messages that inflate too far", async () => {
  await assert.rejects(decodeSamlParam("%%%"), /not base64/);
  const bomb = new Uint8Array(deflateRawSync(Buffer.alloc(8 * 1024 * 1024)));
  await assert.rejects(inflateRaw(bomb), /too large/);
});

test("accepts URL-safe base64 without padding", () => {
  assert.deepEqual([...fromBase64("-_8")], [0xfb, 0xff]);
});

test("reads a SAML response", async () => {
  const message = await readSamlMessage(
    samlResponse({
      destination: "https://sp.test/acs",
      inResponseTo: "_1",
      issueInstant: new Date("2026-12-27T10:00:00Z"),
    }),
  );
  const assertion = message.assertions[0];
  assert.equal(message.type, "Response");
  assert.equal(message.inResponseTo, "_1");
  assert.equal(assertion?.nameId, "ada.lovelace@corp.test");
  assert.deepEqual(assertion?.audiences, ["https://app.sp.test/saml"]);
  assert.equal(assertion?.confirmations[0]?.recipient, "https://sp.test/acs");
  assert.deepEqual(assertion?.attributes, [
    { name: "department", values: ["Hush Projects"] },
  ]);
  assert.equal(message.signature, undefined);
  assert.match(
    assertion?.signature?.certificates[0]?.subject ?? "",
    /signing 2026/,
  );
});

test("rejects XML that is not SAML 2.0", async () => {
  await assert.rejects(readSamlMessage("<html/>"), /not a SAML 2.0 message/);
});

test("reads times with and without a zone", () => {
  assert.equal(parseTime("2026-12-27T10:00:00"), Date.UTC(2026, 11, 27, 10));
  assert.equal(
    parseTime("2026-12-27T12:00:00.1234567+02:00"),
    Date.UTC(2026, 11, 27, 10, 0, 0, 123),
  );
  assert.equal(parseTime("yesterday"), undefined);
});

test("reads certificates made by OpenSSL", async () => {
  const certificate = await parseCertificate(
    readFileSync(
      new URL("../fixtures/certs/openssl.pem", import.meta.url),
      "utf8",
    ),
  );
  assert.equal(
    certificate.subject,
    "O=Fake IdP, CN=login.idp.test signing 2024",
  );
  assert.equal(certificate.notBefore, Date.UTC(2024, 0, 1));
  assert.equal(certificate.notAfter, Date.UTC(2026, 0, 1));
  assert.match(certificate.fingerprint, /^[0-9a-f]{64}$/);
  assert.equal(certificate.publicKey.type, "RSA");
});

test("finds certificates in PEM bundles and metadata", async () => {
  const bundle =
    certificatePem("current") +
    certificatePem("rotated") +
    certificatePem("current");
  assert.equal((await parseCertificates(bundle)).length, 2);
  const body = certificatePem("current").replace(/-----[^-]+-----/g, "");
  const metadata = `<md:KeyDescriptor><ds:X509Certificate>${body}</ds:X509Certificate></md:KeyDescriptor>`;
  assert.equal((await parseCertificates(metadata)).length, 1);
  const key = (use: string, name: "current" | "rotated" | "expired") =>
    `<md:KeyDescriptor${use}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certificatePem(name).replace(/-----[^-]+-----/g, "")}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`;
  const whole = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><md:IDPSSODescriptor>${key(' use="signing"', "current")}${key(' use="encryption"', "rotated")}</md:IDPSSODescriptor><md:SPSSODescriptor>${key("", "expired")}</md:SPSSODescriptor></md:EntityDescriptor>`;
  assert.deepEqual(
    (await parseCertificates(whole)).map((c) => c.subject),
    ["O=Fake IdP TEST ONLY, CN=login.idp.test signing 2026"],
    "only the certificates that sign logins",
  );
  await assert.rejects(parseCertificates("hello"), /certificate/i);
  await assert.rejects(parseCertificates("MIIB"), /Unexpected end|certificate/);
});

test("reads a JWT and explains why it cannot", () => {
  assert.deepEqual(decodeJwt(jwt({ aud: "é" })).claims, { aud: "é" });
  assert.throws(() => decodeJwt("a.b.c.d.e"), /encrypted/);
  assert.throws(() => decodeJwt("opaque"), /not a JWT/);
  assert.throws(() => decodeJwt("bm8.bm8.x"));
});
