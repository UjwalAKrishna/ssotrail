import assert from "node:assert/strict";
import { test } from "node:test";
import { parseCertificates } from "../../src/core/x509.ts";
import { certificatePem } from "../support/saml.ts";
import { check, NOW, samlLogin, trace } from "../support/traces.ts";

const at = (offset: number) => new Date(NOW + offset);

test("a good login has no problems or warnings", async () => {
  const findings = await check(samlLogin({ serverOffset: 0 }));
  const bad = [...findings.values()].filter((f) => f.severity !== "ok");
  assert.deepEqual(bad, []);
  assert.ok(findings.size >= 9);
});

const cases: [
  string,
  Parameters<typeof samlLogin>[0],
  string,
  string,
  RegExp,
][] = [
  [
    "wrong audience",
    { audience: "https://other.test" },
    "saml-audience",
    "problem",
    /https:\/\/other\.test.*https:\/\/app\.sp\.test\/saml/,
  ],
  ["no audience", { audience: "" }, "saml-audience", "warning", /entity ID/],
  [
    "no request to compare with",
    { omitRequest: true },
    "saml-audience",
    "info",
    /nothing to compare/,
  ],
  [
    "not valid yet",
    { notBefore: at(122_000) },
    "saml-validity",
    "problem",
    /2 minutes too early/,
  ],
  [
    "expired",
    { notBefore: at(-600_000), notOnOrAfter: at(-58_000) },
    "saml-validity",
    "problem",
    /1 minute too late/,
  ],
  [
    "valid here, expired by the app's clock",
    { serverOffset: 600_000 },
    "saml-validity",
    "problem",
    /too late/,
  ],
  [
    "app clock ahead",
    { serverOffset: 120_000 },
    "saml-clock-skew",
    "warning",
    /ahead of/,
  ],
  [
    "app clock behind",
    { serverOffset: -120_000, notBefore: at(-3_600_000) },
    "saml-clock-skew",
    "warning",
    /later than the app/,
  ],
  [
    "empty validity period",
    { notBefore: at(10_000), notOnOrAfter: at(10_000) },
    "saml-validity",
    "problem",
    /never valid/,
  ],
  [
    "answer to another request",
    { inResponseTo: "_other" },
    "saml-in-response-to",
    "problem",
    /back button/,
  ],
  [
    "IdP-initiated",
    { inResponseTo: undefined as never },
    "saml-in-response-to",
    "info",
    /IdP-initiated/,
  ],
  [
    "wrong recipient",
    { recipient: "http://app.sp.test/saml/acs" },
    "saml-destination",
    "problem",
    /Recipient is http:/,
  ],
  [
    "posted elsewhere",
    { receivedAt: "https://app.sp.test/other" },
    "saml-destination",
    "problem",
    /ACS/,
  ],
  ["unsigned", { signed: false }, "saml-signature", "problem", /signing/],
  [
    "SHA-1",
    { signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" },
    "saml-sha1",
    "warning",
    /RSA-SHA256/,
  ],
  [
    "expired certificate",
    { certificate: "expired" },
    "saml-certificate-expired",
    "problem",
    /expired on 2026-01-01/,
  ],
  [
    "issuer mismatch",
    { assertionIssuer: "https://evil.test" },
    "saml-issuer",
    "problem",
    /evil/,
  ],
  [
    "lost RelayState",
    { relayState: null },
    "saml-relay-state",
    "warning",
    /exactly/,
  ],
  [
    "changed RelayState",
    { relayState: "/x" },
    "saml-relay-state",
    "warning",
    /exactly/,
  ],
  [
    "rejected by the app",
    { httpStatus: 403 },
    "saml-rejected",
    "problem",
    /log/,
  ],
];

for (const [name, options, id, severity, detail] of cases) {
  test(`explains: ${name}`, async () => {
    const finding = (await check(samlLogin(options))).get(id);
    assert.equal(finding?.severity, severity);
    assert.match(finding?.detail ?? "", detail);
  });
}

test("explains a refused login and hides e-mail addresses in the message", async () => {
  const finding = (
    await check(
      samlLogin({
        status: "Responder",
        subStatus: "RequestDenied",
        statusMessage: "ada.lovelace@corp.test is not assigned",
      }),
    )
  ).get("saml-status");
  assert.match(finding?.title ?? "", /RequestDenied/);
  assert.match(finding?.detail ?? "", /is not assigned/);
  assert.doesNotMatch(finding?.detail ?? "", /ada/);
});

test("compares the certificate with the expected one", async () => {
  const login = samlLogin({ certificate: "rotated" });
  const old = await parseCertificates(certificatePem("current"));
  const both = await parseCertificates(
    certificatePem("current") + certificatePem("rotated"),
  );
  assert.equal(
    (await check(login, old)).get("saml-certificate-mismatch")?.severity,
    "problem",
  );
  assert.equal(
    (await check(login, both)).get("saml-certificate-mismatch")?.severity,
    "ok",
  );
});

test("reports a request without an answer and an unreadable response", async () => {
  const login = samlLogin();
  const [request, response] = login.events;
  assert.ok(request && response);
  assert.ok((await check(trace([request]))).has("saml-no-response"));
  response.params = [{ name: "SAMLResponse", value: "cut-off" }];
  assert.equal((await check(login)).get("unreadable")?.severity, "problem");
});

test("does not guess about time when the file has none", async () => {
  const login = samlLogin();
  for (const e of login.events) e.t = null;
  const findings = await check(login);
  assert.equal(findings.get("saml-validity")?.severity, "info");
  assert.equal(findings.has("saml-clock-skew"), false);
});

test("says so when a trace has no SSO messages", async () => {
  assert.ok((await check(trace([]))).has("no-sso"));
});

test("a login request that stays in the provider's address is counted once", async () => {
  const { events } = samlLogin();
  const [request, response] = events;
  assert.ok(request && response);
  const again = { ...request, method: "POST", seq: 9 };
  const findings = await check(trace([request, response, again]));
  assert.equal(findings.has("saml-no-response"), false);
});
