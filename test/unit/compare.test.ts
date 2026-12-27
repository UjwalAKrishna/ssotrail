import assert from "node:assert/strict";
import { test } from "node:test";
import { compareTraces, type Side } from "../../src/core/compare.ts";
import { decodeTrace } from "../../src/core/steps.ts";
import type { Trace } from "../../src/core/trace.ts";
import {
  check,
  event,
  NOW,
  oidcLogin,
  samlLogin,
  trace,
} from "../support/traces.ts";

async function side(t: Trace): Promise<Side> {
  return {
    steps: await decodeTrace(t),
    findings: [...(await check(t)).values()],
  };
}

test("two good logins at different times are the same", async () => {
  const later = NOW + 86_400_000;
  const result = compareTraces(
    await side(samlLogin()),
    await side(
      samlLogin({
        issueInstant: new Date(later),
        user: "ada.lovelace@corp.test",
      }),
    ),
  );
  assert.deepEqual(
    result.steps.flatMap((s) => s.facts.filter((f) => !f.same)),
    [],
  );
});

test("shows the certificate and audience that changed", async () => {
  const result = compareTraces(
    await side(samlLogin()),
    await side(
      samlLogin({ certificate: "rotated", audience: "https://other.test" }),
    ),
  );
  const changed = result.steps[1]?.facts
    .filter((f) => !f.same)
    .map((f) => f.label);
  assert.deepEqual(changed, ["Audience", "Assertion certificate"]);
  assert.deepEqual(
    result.newFindings.map((f) => f.id),
    ["saml-audience"],
  );
});

test("a missing step does not shift the ones after it", async () => {
  const good = oidcLogin();
  const bad = trace(good.events.filter((e) => e.seq !== 2));
  const result = compareTraces(await side(good), await side(bad));
  assert.deepEqual(
    result.steps.map((s) => [s.good?.kind, s.bad?.kind]),
    [
      ["oidc-authorize", "oidc-authorize"],
      ["oidc-callback", undefined],
      ["oidc-token", "oidc-token"],
    ],
  );
});

test("reports facts that only one side has", async () => {
  const result = compareTraces(
    await side(oidcLogin()),
    await side(oidcLogin({ request: { nonce: null, prompt: "none" } })),
  );
  const changed = result.steps[0]?.facts.filter((f) => !f.same);
  assert.deepEqual(
    changed?.map((f) => [f.label, f.good !== undefined, f.bad !== undefined]),
    [
      ["nonce", true, false],
      ["prompt", false, true],
    ],
  );
});

test("page loads are ignored", async () => {
  const good = trace([event(1, {})]);
  assert.deepEqual(
    compareTraces(await side(good), await side(trace([]))).steps,
    [],
  );
});
