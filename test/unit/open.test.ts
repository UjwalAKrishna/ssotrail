import assert from "node:assert/strict";
import { test } from "node:test";
import { openTrace } from "../../src/core/open.ts";
import { check, samlLogin } from "../support/traces.ts";

test("opens its own export and drops unknown fields", async () => {
  const login = samlLogin();
  const opened = await openTrace(
    `\uFEFF${JSON.stringify({ ...login, extra: 1 })}`,
  );
  assert.deepEqual(opened, login);
});

for (const [name, text, message] of [
  ["not JSON", "hello", /not JSON/],
  ["other JSON", "{}", /format marker/],
  ["a list", "[]", /not an object/],
  [
    "newer version",
    JSON.stringify({ ...samlLogin(), version: 2 }),
    /format version 2/,
  ],
  [
    "broken event",
    JSON.stringify({ ...samlLogin(), events: [{ seq: 1 }] }),
    /event 1/,
  ],
  [
    "wrong type",
    JSON.stringify({ ...samlLogin(), masked: "no" }),
    /true or false/,
  ],
  ["empty SAML-tracer file", `{"requests":[]}`, /no page requests/],
  ["broken SAML-tracer file", `{"requests":[{}]}`, /no method or URL/],
] as const) {
  test(`refuses ${name} with a clear message`, async () => {
    await assert.rejects(openTrace(text), message);
  });
}

/** The shape SAML-tracer 1.x writes, built from its export code. */
function samlTracerFile(
  change: (post: [string, string][]) => [string, string][] = (p) => p,
) {
  const [request, response] = samlLogin({
    audience: "https://other.test",
  }).events;
  assert.ok(request && response);
  const xml = Buffer.from(response.params[0]?.value ?? "", "base64").toString();
  const html = [{ name: "Accept", value: "text/html,*/*" }];
  const date = [{ name: "Date", value: "Sun, 27 Dec 2026 10:00:02 GMT" }];
  const post = [
    ...response.params.map((p): [string, string] => [p.name, p.value]),
    ["password", "hunter2"] as [string, string],
  ];
  return {
    requests: [
      {
        method: "GET",
        url: request.url,
        requestId: "request-1",
        requestHeaders: html,
        responseHeaders: date,
        responseStatus: 200,
        get: [],
        protocol: "SAML-P",
      },
      {
        method: "GET",
        url: "https://app.sp.test/logo.png",
        requestHeaders: [],
        responseHeaders: [],
      },
      {
        method: "POST",
        url: response.url,
        requestId: "request-2",
        requestHeaders: html,
        responseHeaders: [...date, { name: "Location", value: "/home" }],
        responseStatus: 302,
        post: change(post),
        saml: xml,
        protocol: "SAML-P",
      },
    ],
    timestamp: "2026-12-27T10:01:00.000Z",
  };
}

test("imports a SAML-tracer export", async () => {
  const opened = await openTrace(JSON.stringify(samlTracerFile()));
  assert.equal(opened.events.length, 2, "images are left out");
  assert.equal(opened.events[1]?.redirect, "https://app.sp.test/home");
  assert.deepEqual(opened.events[1]?.otherFields, ["password"]);
  assert.doesNotMatch(JSON.stringify(opened), /hunter2/);
  const findings = await check(opened);
  assert.equal(findings.get("saml-audience")?.severity, "problem");
  assert.equal(findings.get("saml-validity")?.severity, "ok");
  assert.equal(findings.get("saml-relay-state")?.severity, "ok");
  assert.equal(findings.get("saml-signature-check")?.severity, "ok");
});

test("imports a SAML-tracer export with overwritten values", async () => {
  const file = samlTracerFile((post) => post.map(([name]) => [name, "***"]));
  const findings = await check(await openTrace(JSON.stringify(file)));
  assert.equal(findings.get("saml-audience")?.severity, "problem");
  assert.equal(
    findings.has("saml-relay-state"),
    false,
    "a hidden value is not a lost value",
  );
  assert.equal(findings.has("unreadable"), false);
  assert.match(
    findings.get("saml-signature-check")?.detail ?? "",
    /decoded copy/,
  );
});

test("imports the older header format", async () => {
  const file = samlTracerFile();
  const legacy = {
    requests: file.requests.map((r) => ({
      ...r,
      requestHeaders: r.requestHeaders.map((h) => [h.name, h.value]),
      responseHeaders: r.responseHeaders.map((h) => [h.name, h.value]),
    })),
  };
  assert.equal((await openTrace(JSON.stringify(legacy))).events.length, 2);
});
