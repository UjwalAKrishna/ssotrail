import assert from "node:assert/strict";
import { test } from "node:test";
import {
  check,
  event,
  idToken,
  NOW,
  type OidcLogin,
  oidcLogin,
  trace,
  VERIFIER,
} from "../support/traces.ts";

test("a good code login has no problems or warnings", async () => {
  const findings = await check(oidcLogin());
  const bad = [...findings.values()].filter((f) =>
    ["problem", "warning"].includes(f.severity),
  );
  assert.deepEqual(bad, []);
  assert.match(findings.get("oidc-pkce")?.detail ?? "", /fits the challenge/);
});

const hybrid = (
  claims: Record<string, unknown> = {},
  more: OidcLogin = {},
): OidcLogin => ({
  ...more,
  request: { response_type: "code id_token", ...more.request },
  callback: { id_token: idToken(claims), ...more.callback },
  fragment: true,
});

test("a good hybrid login passes the ID token checks", async () => {
  const findings = await check(oidcLogin(hybrid()));
  for (const id of [
    "oidc-nonce",
    "oidc-audience",
    "oidc-lifetime",
    "oidc-state",
  ]) {
    assert.equal(findings.get(id)?.severity, "ok", id);
  }
});

const cases: [string, OidcLogin, string, string, RegExp][] = [
  [
    "callback at another address",
    { callbackUrl: "https://app.sp.test/callback/" },
    "oidc-redirect-uri",
    "problem",
    /trailing slash/,
  ],
  [
    "wrong state",
    { callback: { state: "other" } },
    "oidc-state",
    "problem",
    /two logins/,
  ],
  [
    "state dropped",
    { callback: { state: null } },
    "oidc-state",
    "problem",
    /drops parameters/,
  ],
  [
    "no state",
    { request: { state: null }, callback: { state: null } },
    "oidc-state",
    "warning",
    /attacker/,
  ],
  [
    "no PKCE",
    { request: { code_challenge: null, code_challenge_method: null } },
    "oidc-pkce",
    "warning",
    /recommended/,
  ],
  [
    "plain PKCE",
    { request: { code_challenge: VERIFIER, code_challenge_method: null } },
    "oidc-pkce",
    "warning",
    /S256/,
  ],
  [
    "PKCE verifier missing",
    { token: { code_verifier: null } },
    "oidc-pkce",
    "problem",
    /without code_verifier/,
  ],
  [
    "PKCE verifier wrong",
    { token: { code_verifier: "x" } },
    "oidc-pkce",
    "problem",
    /overwritten/,
  ],
  [
    "PKCE with a server-side token request",
    { token: null },
    "oidc-pkce",
    "ok",
    /made by the server/,
  ],
  [
    "token request with another redirect_uri",
    { token: { redirect_uri: "https://app.sp.test/cb" } },
    "oidc-token-redirect-uri",
    "problem",
    /identical/,
  ],
  [
    "client secret in the browser",
    { token: { client_secret: "s3cret" } },
    "oidc-secret-in-browser",
    "problem",
    /every visitor/,
  ],
  [
    "failed token request",
    { tokenStatus: 400 },
    "oidc-token-failed",
    "problem",
    /already used/,
  ],
  [
    "error callback",
    {
      callback: {
        code: null,
        error: "access_denied",
        error_description: "No, ada@corp.test",
      },
      token: null,
    },
    "oidc-error",
    "problem",
    /declined.*No, MASKED/,
  ],
  [
    "callback page fails",
    { callbackStatus: 500 },
    "oidc-callback-failed",
    "problem",
    /log/,
  ],
  [
    "plain http callback",
    { request: { redirect_uri: "http://app.sp.test/callback" } },
    "oidc-insecure-redirect",
    "warning",
    /network/,
  ],
  [
    "implicit flow",
    { request: { response_type: "token" } },
    "oidc-implicit",
    "warning",
    /PKCE/,
  ],
  [
    "nonce mismatch",
    hybrid({ nonce: "other" }),
    "oidc-nonce",
    "problem",
    /refuse/,
  ],
  [
    "nonce missing",
    hybrid({}, { request: { nonce: null } }),
    "oidc-nonce",
    "problem",
    /required/,
  ],
  [
    "token for another client",
    hybrid({ aud: ["other"] }),
    "oidc-audience",
    "problem",
    /web-app/,
  ],
  [
    "expired token",
    hybrid({ exp: NOW / 1000 - 58 }),
    "oidc-lifetime",
    "problem",
    /1 minute before/,
  ],
  [
    "token from the future",
    hybrid({ iat: NOW / 1000 + 602 }),
    "oidc-lifetime",
    "warning",
    /10 minutes/,
  ],
  [
    "two issuers",
    hybrid({}, { callback: { iss: "https://other.test" } }),
    "oidc-issuer",
    "problem",
    /other\.test/,
  ],
];

for (const [name, options, id, severity, detail] of cases) {
  test(`explains: ${name}`, async () => {
    const finding = (await check(oidcLogin(options))).get(id);
    assert.equal(finding?.severity, severity);
    assert.match(finding?.detail ?? "", detail);
  });
}

test("an unsigned ID token is a problem", async () => {
  const [, claims] = idToken().split(".");
  const none = `${Buffer.from('{"alg":"none"}').toString("base64url")}.${claims}.`;
  const login = oidcLogin({ ...hybrid(), callback: { id_token: none } });
  assert.equal((await check(login)).get("oidc-unsigned")?.severity, "problem");
});

test("a provider error page is read as a refused redirect_uri", async () => {
  const [request] = oidcLogin().events;
  assert.ok(request);
  const direct = await check(trace([{ ...request, status: 400 }]));
  assert.match(
    direct.get("oidc-redirect-uri")?.detail ?? "",
    /character for character/,
  );
  const viaPage = await check(
    trace([
      request,
      event(2, { url: "https://login.op.test/error", status: 400 }),
    ]),
  );
  assert.equal(viaPage.get("oidc-redirect-uri")?.severity, "problem");
  assert.equal(
    (await check(trace([request]))).get("oidc-no-callback")?.severity,
    "warning",
  );
});

test("a callback in an app scheme is found in the redirect", async () => {
  const [request] = oidcLogin({
    request: { redirect_uri: "myapp://callback" },
  }).events;
  assert.ok(request);
  request.redirect = "myapp://callback?code=c&state=hush-state";
  const findings = await check(trace([request]));
  assert.equal(findings.get("oidc-redirect-uri")?.severity, "ok");
  assert.equal(findings.get("oidc-state")?.severity, "ok");
});

test("a second login does not take the first one's callback", async () => {
  const first = oidcLogin({ token: null }).events;
  const second = oidcLogin({
    token: null,
    request: { state: "hush-state-2" },
    callback: { state: "hush-state-2" },
  }).events;
  const [a, aBack] = first;
  const [b, bBack] = second;
  assert.ok(a && b && aBack && bBack);
  const events = [a, b, bBack, aBack].map((e, i) => ({ ...e, seq: i + 1 }));
  assert.equal((await check(trace(events))).get("oidc-state")?.severity, "ok");
});

test("an ordinary code parameter is not taken for a callback", async () => {
  const findings = await check(
    trace([event(1, { url: "https://shop.test/?code=SAVE10" })]),
  );
  assert.ok(findings.has("no-sso"));
});

test("provider pages that keep the request in their address are not new logins", async () => {
  const { events } = oidcLogin();
  const [request, ...rest] = events;
  assert.ok(request);
  const password = {
    ...request,
    seq: 9,
    method: "POST",
    url: request.url.replace("authorize", "login"),
  };
  const findings = await check(trace([request, password, ...rest]));
  assert.equal(findings.has("oidc-no-callback"), false);
  assert.equal(findings.get("oidc-state")?.severity, "ok");
});
