import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MAX_EVENTS,
  Recorder,
  type RequestDetails,
} from "../../src/core/recorder.ts";

const start = () => Recorder.start("id", "Login", 7, 1000);

function details(partial: Partial<RequestDetails>): RequestDetails {
  return {
    requestId: "1",
    tabId: 7,
    url: "https://app.test/",
    method: "GET",
    type: "main_frame",
    timeStamp: 1000.4,
    ...partial,
  };
}

const bytes = (text: string) => ({
  raw: [{ bytes: new TextEncoder().encode(text).buffer }],
});

test("keeps protocol fields and only the names of others", () => {
  const recorder = start();
  recorder.request(
    details({
      method: "POST",
      requestBody: {
        formData: {
          SAMLResponse: ["abc"],
          username: ["ada"],
          password: ["hunter2"],
        },
      },
    }),
  );
  const event = recorder.state.trace.events[0];
  assert.deepEqual(event?.params, [{ name: "SAMLResponse", value: "abc" }]);
  assert.deepEqual(event?.otherFields, ["username", "password"]);
  assert.doesNotMatch(JSON.stringify(recorder.state), /ada|hunter2/);
});

test("follows a redirect chain under one request ID", () => {
  const recorder = start();
  recorder.request(details({ url: "https://op.test/authorize" }));
  recorder.response({
    ...details({ url: "https://op.test/authorize" }),
    timeStamp: 1100,
    statusCode: 302,
    responseHeaders: [
      { name: "Location", value: "https://app.test/cb#id_token=x&state=y" },
      { name: "date", value: "Sun, 27 Dec 2026 10:00:00 GMT" },
      { name: "Set-Cookie", value: "session=hush" },
    ],
  });
  recorder.redirect({
    ...details({ url: "https://op.test/authorize" }),
    statusCode: 302,
    redirectUrl: "https://app.test/cb",
  });
  recorder.request(details({ url: "https://app.test/cb" }));
  recorder.finish({ requestId: "1" });
  const [first, second] = recorder.state.trace.events;
  assert.equal(first?.status, 302);
  assert.equal(first?.serverDate, Date.UTC(2026, 11, 27, 10));
  assert.equal(second?.url, "https://app.test/cb#id_token=x&state=y");
  assert.deepEqual(recorder.state.running, {});
  assert.doesNotMatch(JSON.stringify(recorder.state), /hush/);
});

test("reads token requests sent as a form, as raw text and as JSON", () => {
  const recorder = start();
  const base = {
    method: "POST",
    type: "xmlhttprequest",
    url: "https://op.test/token",
  };
  recorder.request(
    details({
      ...base,
      requestBody: { formData: { grant_type: ["refresh_token"] } },
    }),
  );
  recorder.request(
    details({
      ...base,
      requestBody: bytes("grant_type=authorization_code&code=1"),
    }),
  );
  recorder.request(
    details({
      ...base,
      requestBody: bytes('{"grant_type":"authorization_code","n":1}'),
    }),
  );
  assert.deepEqual(
    recorder.state.trace.events.map((e) => e.params[0]?.value),
    ["refresh_token", "authorization_code", "authorization_code"],
  );
});

test("ignores background requests, preflights and other resources", () => {
  const recorder = start();
  const fetch = { type: "xmlhttprequest" };
  assert.equal(
    recorder.request(details({ ...fetch, url: "https://app.test/api" })),
    false,
  );
  assert.equal(
    recorder.request(details({ ...fetch, requestBody: bytes("{broken") })),
    false,
  );
  assert.equal(recorder.request(details({ method: "OPTIONS" })), false);
  assert.equal(recorder.request(details({ type: "image" })), false);
  assert.equal(recorder.request(details({ url: "chrome://settings" })), false);
  assert.equal(
    recorder.response({ ...details({ requestId: "9" }), statusCode: 200 }),
    false,
  );
  assert.deepEqual(recorder.state.trace.events, []);
});

test("records network errors", () => {
  const recorder = start();
  recorder.request(details({}));
  recorder.finish({ requestId: "1", error: "net::ERR_CONNECTION_REFUSED" });
  assert.equal(
    recorder.state.trace.events[0]?.error,
    "net::ERR_CONNECTION_REFUSED",
  );
});

test("stops at the size limits and says so", () => {
  const recorder = start();
  for (let i = 0; i <= MAX_EVENTS; i++)
    recorder.request(details({ requestId: String(i) }));
  assert.equal(recorder.state.trace.events.length, MAX_EVENTS);
  assert.equal(recorder.state.trace.truncated, true);

  const big = start();
  const value = "x".repeat(5 * 1024 * 1024);
  const post = {
    method: "POST",
    requestBody: { formData: { SAMLResponse: [value] } },
  };
  big.request(details(post));
  big.request(details(post));
  assert.equal(big.state.trace.events.length, 1);
  assert.equal(big.state.trace.truncated, true);
});
