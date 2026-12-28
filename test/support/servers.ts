import { createHash } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import {
  authnRequest,
  jwt,
  type ResponseOptions,
  samlResponse,
  toPost,
  toRedirect,
} from "./saml.ts";

/**
 * A fake SAML service provider and OIDC client, a SAML identity provider and an OIDC provider.
 * Browsers resolve every name under .localhost to this computer.
 */
export const APP = "http://app.localhost:18500";
export const IDP = "http://idp.localhost:18501";
export const OP = "http://login.localhost:18502";

const PASSWORD_FORM = `<label>User <input name="username" value="ada.lovelace@corp.test"></label>
  <label>Password <input name="password" type="password" value="hunter2-typed-password"></label>
  <button>Sign in</button>`;

function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><title>${title}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:12vh auto;padding:0 1rem;color:#171a23}label{display:block;margin:0 0 .8rem}input{display:block;width:100%;padding:.5rem;font:inherit;box-sizing:border-box}button{padding:.55rem 1rem;font:inherit}</style>
<h1>${title}</h1>${body}</html>`;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;");
}

function hidden(fields: Record<string, string>): string {
  return Object.entries(fields)
    .map(
      ([name, value]) =>
        `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`,
    )
    .join("");
}

async function readForm(request: IncomingMessage): Promise<URLSearchParams> {
  let body = "";
  for await (const chunk of request) body += chunk;
  return new URLSearchParams(body);
}

function redirect(response: ServerResponse, location: string): void {
  response
    .writeHead(302, {
      location,
      "set-cookie": "session=cookie-value; HttpOnly",
    })
    .end();
}

function send(response: ServerResponse, status: number, html: string): void {
  response
    .writeHead(status, { "content-type": "text/html; charset=utf-8" })
    .end(html);
}

type Handler = (
  url: URL,
  request: IncomingMessage,
  response: ServerResponse,
) => unknown;

/** Ways in which the fake identity provider can be configured wrongly. */
export const SAML_CASES: Record<string, () => Partial<ResponseOptions>> = {
  good: () => ({}),
  audience: () => ({ audience: `${APP}/metadata/` }),
  certificate: () => ({ certificate: "expired" }),
  rewritten: () => ({ rewrite: ["Hush Projects", "Hush  Projects"] }),
  clock: () => ({
    issueInstant: new Date(Date.now() + 300_000),
    notBefore: new Date(Date.now() + 270_000),
    notOnOrAfter: new Date(Date.now() + 600_000),
  }),
};

const app: Handler = async (url, request, response) => {
  if (url.pathname === "/saml/login") {
    const id = `_req${Date.now()}`;
    const xml = authnRequest({
      id,
      issuer: `${APP}/metadata`,
      acsUrl: `${APP}/saml/acs`,
      destination: `${IDP}/sso`,
    });
    const query = new URLSearchParams({
      SAMLRequest: toRedirect(xml),
      RelayState: `/reports?case=${url.searchParams.get("case") ?? "good"}`,
    });
    return redirect(response, `${IDP}/sso?${query}`);
  }
  if (url.pathname === "/saml/acs") {
    const xml = Buffer.from(
      (await readForm(request)).get("SAMLResponse") ?? "",
      "base64",
    ).toString();
    if (xml.includes(`<saml:Audience>${APP}/metadata</saml:Audience>`)) {
      return redirect(response, `${APP}/home`);
    }
    return send(
      response,
      403,
      page("Invalid SAML response", "<p>Contact your administrator.</p>"),
    );
  }
  if (url.pathname === "/oidc/popup") {
    return send(
      response,
      200,
      page(
        "App",
        `<button onclick="window.open('/oidc/login?mode=code')">Sign in in a new window</button>`,
      ),
    );
  }
  if (url.pathname === "/oidc/login")
    return send(response, 200, oidcStart(url));
  if (url.pathname === "/callback") return send(response, 200, oidcCallback());
  return send(response, 200, page("Signed in", "<p>Welcome back, Ada.</p>"));
};

/** A browser app: it creates state, nonce and PKCE values itself and keeps them in sessionStorage. */
function oidcStart(url: URL): string {
  const mode = url.searchParams.get("mode") ?? "code";
  const redirectUri =
    mode === "refused" ? `${APP}/callback/` : `${APP}/callback`;
  return page(
    "App",
    `<p>Redirecting to sign in</p><script>
const random = () => Array.from(crypto.getRandomValues(new Uint8Array(24)), (b) => b.toString(16).padStart(2, "0")).join("");
const b64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
(async () => {
  const verifier = random(), state = random(), nonce = random();
  const challenge = b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  sessionStorage.setItem("verifier", ${mode === "overwritten" ? "random()" : "verifier"});
  const query = new URLSearchParams({
    client_id: "web-app", response_type: ${JSON.stringify(mode === "hybrid" ? "code id_token" : "code")}, scope: "openid profile",
    redirect_uri: ${JSON.stringify(redirectUri)}, state, nonce, code_challenge: challenge, code_challenge_method: "S256",
  });
  setTimeout(() => location.assign(${JSON.stringify(OP)} + "/authorize?" + query), 50);
})();
</script>`,
  );
}

function oidcCallback(): string {
  return page(
    "Signing in",
    `<p id="result">Working</p><script>
(async () => {
  const params = new URLSearchParams(location.hash.slice(1) || location.search);
  const response = await fetch(${JSON.stringify(OP)} + "/token", { method: "POST", body: new URLSearchParams({
    grant_type: "authorization_code", client_id: "web-app", code: params.get("code"),
    redirect_uri: ${JSON.stringify(`${APP}/callback`)}, code_verifier: sessionStorage.getItem("verifier"),
  })});
  document.getElementById("result").textContent = response.ok ? "Signed in" : "Sign-in failed";
})();
</script>`,
  );
}

const idp: Handler = async (url, request, response) => {
  if (url.pathname === "/sso") {
    const relayState = url.searchParams.get("RelayState") ?? "";
    const form = `<form method="post" action="/login">${hidden({ RelayState: relayState, asked: url.searchParams.get("SAMLRequest") ?? "" })}${PASSWORD_FORM}</form>`;
    return send(response, 200, page("Fake IdP", form));
  }
  if (url.pathname === "/login") {
    const form = await readForm(request);
    const relayState = form.get("RelayState") ?? "";
    const name =
      new URLSearchParams(relayState.split("?")[1]).get("case") ?? "good";
    const { inflateRawSync } = await import("node:zlib");
    const asked = inflateRawSync(
      Buffer.from(form.get("asked") ?? "", "base64"),
    ).toString();
    const xml = samlResponse({
      inResponseTo: / ID="([^"]+)"/.exec(asked)?.[1] ?? "",
      destination: `${APP}/saml/acs`,
      issuer: `${IDP}/metadata`,
      audience: `${APP}/metadata`,
      issueInstant: new Date(),
      user: form.get("username") ?? "",
      ...SAML_CASES[name]?.(),
    });
    const fields = hidden({
      SAMLResponse: toPost(xml),
      RelayState: relayState,
    });
    return send(
      response,
      200,
      page(
        "Signing in",
        `<form method="post" action="${APP}/saml/acs">${fields}</form><script>document.forms[0].submit()</script>`,
      ),
    );
  }
  return send(response, 404, page("Not found", ""));
};

const codes = new Map<string, URLSearchParams>();

const op: Handler = async (url, request, response) => {
  if (url.pathname === "/authorize") {
    if (url.searchParams.get("redirect_uri") !== `${APP}/callback`) {
      return send(
        response,
        400,
        page(
          "Error",
          "<p>invalid_request: redirect_uri is not registered.</p>",
        ),
      );
    }
    const form = `<form method="post" action="/login${escapeHtml(url.search)}">${PASSWORD_FORM}</form>`;
    return send(response, 200, page("Fake OIDC provider", form));
  }
  if (url.pathname === "/login") {
    const code = `code-${codes.size + 1}-hush`;
    codes.set(code, url.searchParams);
    const result = new URLSearchParams({
      code,
      state: url.searchParams.get("state") ?? "",
    });
    const hybrid = url.searchParams.get("response_type")?.includes("id_token");
    if (hybrid) {
      const now = Math.floor(Date.now() / 1000);
      const claims = {
        iss: OP,
        aud: "web-app",
        sub: "ada-hush-subject",
        nonce: url.searchParams.get("nonce"),
        iat: now,
        exp: now + 3600,
      };
      result.set("id_token", jwt(claims));
    }
    return redirect(response, `${APP}/callback${hybrid ? "#" : "?"}${result}`);
  }
  if (url.pathname === "/token") {
    const form = await readForm(request);
    const asked = codes.get(form.get("code") ?? "");
    const hash = createHash("sha256")
      .update(form.get("code_verifier") ?? "")
      .digest("base64url");
    const ok = asked?.get("code_challenge") === hash;
    response.writeHead(ok ? 200 : 400, {
      "content-type": "application/json",
      "access-control-allow-origin": APP,
    });
    return response.end(
      ok
        ? '{"access_token":"at-hush","token_type":"Bearer"}'
        : '{"error":"invalid_grant"}',
    );
  }
  return send(response, 404, page("Not found", ""));
};

function listen(handler: Handler, origin: string): Promise<Server> {
  const server = createServer((request, response) => {
    Promise.resolve(
      handler(new URL(request.url ?? "/", origin), request, response),
    ).catch((error: unknown) => response.writeHead(500).end(String(error)));
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(Number(new URL(origin).port), "127.0.0.1", () =>
      resolve(server),
    );
  });
}

/** Starts all three. Returns a function that stops them. */
export async function startServers(): Promise<() => Promise<void>> {
  const servers = await Promise.all([
    listen(app, APP),
    listen(idp, IDP),
    listen(op, OP),
  ]);
  return async () => {
    for (const server of servers) {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  };
}
