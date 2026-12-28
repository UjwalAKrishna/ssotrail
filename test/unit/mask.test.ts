import assert from "node:assert/strict";
import { test } from "node:test";
import { runChecks } from "../../src/core/checks.ts";
import { Masker, maskTrace } from "../../src/core/mask.ts";
import { PROTOCOL_PARAMS } from "../../src/core/params.ts";
import { decodeTrace } from "../../src/core/steps.ts";
import { parseTrace, type Trace } from "../../src/core/trace.ts";
import { toPost } from "../support/saml.ts";
import {
  event,
  idToken,
  oidcLogin,
  samlLogin,
  trace,
} from "../support/traces.ts";

async function mask(t: Trace): Promise<{ masked: Trace; json: string }> {
  const masker = new Masker();
  const findings = await runChecks(await decodeTrace(t), { masker });
  const masked = await maskTrace(t, findings, masker);
  return { masked, json: JSON.stringify(masked) };
}

function assertNoSecrets(json: string): void {
  // The fixtures use these words in every value that must not leave the browser.
  // Certificates stay readable, and their base64 text could contain any word by chance.
  const text = json.replace(/<ds:X509Certificate>[^<]+/g, "");
  assert.doesNotMatch(text, /hush|ada\.|lovelace|aHVzaC|dashboard/i);
}

test("a masked SAML trace has no secrets but can still be read", async () => {
  const { masked, json } = await mask(
    samlLogin({ audience: "https://other.test" }),
  );
  assertNoSecrets(json);
  const steps = await decodeTrace(masked);
  assert.deepEqual(
    steps.map((s) => s.kind),
    ["saml-request", "saml-response"],
  );
  const assertion = steps[1]?.saml?.assertions[0];
  assert.deepEqual(assertion?.audiences, ["https://other.test"]);
  assert.match(assertion?.nameId ?? "", /^MASKED-/);
  assert.equal(assertion?.attributes[0]?.name, "department");
  assert.match(
    assertion?.signature?.certificates[0]?.subject ?? "",
    /signing 2026/,
  );
  assert.ok(
    masked.findings?.some(
      (f) => f.id === "saml-audience" && f.severity === "problem",
    ),
  );
});

test("a masked OIDC trace has no secrets but can still be read", async () => {
  const login = oidcLogin({
    request: {
      response_type: "code id_token",
      login_hint: "ada.lovelace@corp.test",
    },
    callback: { id_token: idToken() },
    token: { client_secret: "hush-client" },
    fragment: true,
  });
  const { masked, json } = await mask(login);
  assertNoSecrets(json);
  const steps = await decodeTrace(masked);
  assert.equal(steps[1]?.idToken?.claims.aud, "web-app");
  assert.match(String(steps[1]?.idToken?.claims.sub), /^MASKED-/);
  const state = (i: number) =>
    steps[i]?.params.find((p) => p.name === "state")?.value;
  assert.match(state(0) ?? "", /^MASKED-/);
  assert.equal(state(0), state(1), "equal values keep equal tags");
});

test("unknown fields and redirects are masked too", async () => {
  const { masked, json } = await mask(
    trace([
      event(1, {
        url: "https://ada.lovelace:hush@app.sp.test/reset/hush1234567890abcdef/ada.lovelace@corp.test?ticket=hush&next=%2Fhush",
        redirect:
          "https://app.sp.test/x?redirect_uri=https%3A%2F%2Fapp.sp.test%2F%3Ft%3Dhush#/cb/hush-route-with-12345",
        error: "failed for ada.lovelace@corp.test",
      }),
      event(2, { redirect: `myapp://cb#id_token=${idToken()}&state=hush` }),
      event(3, { url: `https://app.sp.test/?${"hush".repeat(10)}` }),
      event(4, {
        url: "https://login.op.test/3f2504e0-4f89-11d3-9a0c-0305e82c3301/v2/",
      }),
      event(5, { url: "data:hush" }),
      event(6, { url: "com.app.test:/oauth2redirect?code=hush" }),
    ]),
  );
  assertNoSecrets(json);
  assert.match(
    masked.events[0]?.url ?? "",
    /^https:\/\/app\.sp\.test\/reset\/MASKED-/,
  );
  assert.match(masked.events[0]?.url ?? "", /ticket=MASKED-/);
  assert.match(
    masked.events[3]?.url ?? "",
    /3f2504e0-/,
    "tenant IDs stay readable",
  );
});

test("every recorded parameter is masked unless it is known to be harmless", async () => {
  const readable = new Set<string>();
  for (const name of PROTOCOL_PARAMS) {
    if (
      new Masker().param(name, "zq7hushzq7hushzq7hush") ===
      "zq7hushzq7hushzq7hush"
    ) {
      readable.add(name);
    }
  }
  assert.deepEqual([...readable].sort(), [
    "SAMLEncoding",
    "SigAlg",
    "acr_values",
    "audience",
    "client_assertion_type",
    "client_id",
    "code_challenge_method",
    "display",
    "error",
    "error_description",
    "expires_in",
    "grant_type",
    "max_age",
    "prompt",
    "resource",
    "response_mode",
    "response_type",
    "scope",
    "token_type",
    "ui_locales",
  ]);
});

test("error messages about unreadable messages do not quote them", async () => {
  const part = (text: string) => Buffer.from(text).toString("base64url");
  for (const [name, value] of [
    ["SAMLResponse", toPost("<hush")],
    ["SAMLResponse", toPost("<hush><lovelace></hush>")],
    ["SAMLResponse", toPost("<hush>&hush;</hush>")],
    ["SAMLResponse", toPost("<hush/>")],
    ["id_token", `${part("{}")}.${part("hush, not json")}.x`],
  ] as const) {
    const params = [
      { name, value },
      { name: "state", value: "x" },
    ];
    const { masked, json } = await mask(
      trace([event(1, { method: "POST", params })]),
    );
    assertNoSecrets(json);
    assert.ok(masked.findings?.some((f) => f.id === "unreadable"));
  }
});

test("tags are random, so two exports cannot be linked", () => {
  assert.notEqual(new Masker().value("x"), new Masker().value("x"));
});

test("masking twice changes nothing, and the result is a valid trace", async () => {
  const { masked } = await mask(samlLogin());
  const again = await maskTrace(masked, masked.findings ?? []);
  assert.deepEqual(again.events, masked.events);
  assert.deepEqual(parseTrace(JSON.parse(JSON.stringify(masked))), masked);
});
