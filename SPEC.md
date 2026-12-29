# ssotrail: product specification

## 1. Problem
A single sign-on login fails with "invalid response" or just loops. The evidence is spread over a chain of redirects,
is base64 or deflate encoded, and lives in two specifications. Many tracers cover only one of them, and sending a raw
capture to a vendor can leak live tokens.

One problem: **record one login, show SAML and OIDC steps on one timeline, say in plain words what is wrong, and make the
trace safe to share.**

## 2. First version
1. Record one login: the tab you start in, plus windows it opens. Start and stop from the toolbar popup.
2. One timeline: SAML requests and responses (decoded), SAML logout, OIDC/OAuth authorization requests, callbacks,
   browser-side token requests, and the page loads between them.
3. Plain-language checks (section 6).
4. Compare a good trace with a bad one.
5. Export with secrets masked by default.
6. Offline viewer: one HTML file, no network, that opens an exported trace.
7. Import of SAML-tracer JSON exports.

Left out: changing or forging assertions, replaying tokens or requests, decrypting assertions, creating or changing
XML signatures, verifying JWT signatures, WS-Federation, response bodies, cookies, any server or account.

## 3. Privacy rules
- Nothing leaves the browser. Extension pages have `connect-src 'none'`; there is no fetch, telemetry or remote code.
- Traffic is looked at only while a recording is running, and only for the recorded tabs.
- The trace is held in `storage.session` (memory), so closing the browser removes it.
- Cookies and request headers are never read. From response headers only `Location` and `Date` are kept.
- Form fields that are not SAML/OIDC parameters are recorded by name only, so typed passwords are never stored.
- Masking is an allow-list. Only fields known to be harmless keep their value; everything else becomes `MASKED-` and eight
  random hex digits. Equal values get equal tags inside one file. Tags are random rather than hashes, so they cannot be
  checked against guesses.
- An unmasked export needs an explicit tick and is named `...-UNMASKED.json`.

## 4. Surfaces
- **Popup**: record this tab / stop and view / open viewer.
- **Viewer** (`viewer.html`): findings, timeline, detail pane (facts, parameters, decoded XML or claims), compare, export,
  import, masked on screen until "Show secrets" is ticked. An optional expected IdP certificate (PEM or metadata XML) can
  be pasted or loaded for the certificate and signature checks. From metadata, only signing certificates of the identity
  provider role are used.
- **Offline viewer** (`ssotrail-viewer.html`): the same page in one file, with a hash-based CSP that blocks all network access.

There is no CLI, so there are no exit codes.

## 5. Trace format
JSON: `{ format: "ssotrail-trace", version: 1, id, name, startedAt, endedAt, masked, truncated, events[], findings? }`.
An event is `{ seq, t, method, url, type, params[], otherFields[], status?, redirect?, serverDate?, respondedAt?, error?, decoded? }`.
Masked exports carry `findings`, computed before masking, because some checks (PKCE hash) need the real value, and `decoded` messages with
their secret parts replaced.
Limits: 500 events and 8 MB per recording; the trace is marked `truncated` beyond that.

## 6. Checks
SAML: status code; missing response; `InResponseTo`; `Destination` and `Recipient`; audience; `NotBefore` / `NotOnOrAfter`
against the service provider's clock; clock skew; signature present; signature valid (section 6.1); weak algorithm; certificate expired, not yet valid or
different from the expected one; issuer mismatch; `RelayState`; error status from the receiving page.
OIDC/OAuth: error parameters; refused `redirect_uri`; callback URL and `redirect_uri` equality; `state`; `nonce`; PKCE
presence, method and verifier; ID token audience, issuer and lifetime; client secret in the browser; failed token request;
missing callback.
Each result is `problem`, `warning`, `info` or `ok`, and points at the steps it came from.

### 6.1 Signature verification
A diagnosis of captured `Response` messages with status Success. It reads only. Code: `c14n.ts`, `signature.ts`.

- For every `ds:Signature` in the message: the digest of the referenced element, and the signature value over `SignedInfo`,
  with Web Crypto. Expected certificates are tried first, then the ones in the message.
- Results: valid; content changed after signing (digest mismatch); value does not match the certificate; signed with a
  certificate other than the expected one; not or only partly checked, with the reason. An unsupported algorithm or
  transform is named and never treated as valid or invalid.
- Supported: RSA PKCS#1 v1.5 with SHA-256/384/512; ECDSA-SHA256 on P-256, P-384, P-521; digests SHA-256/384/512; transforms
  "enveloped signature" followed by exclusive canonicalisation (with `PrefixList`; the "WithComments" form too).
- Coverage: a signature counts for an element only when it is a direct child of the element whose ID it references, as SAML
  requires. An assertion anywhere in the message (outside `Advice`) that no signature covers, next to something that is
  signed, gives a warning. The content of a signature is not covered by it. An ID used twice is refused.
- The message must be available as it was sent: imported files with only a decoded copy are "not checked", and so are
  XML 1.1 and declared encodings other than UTF-8.
- Not checked: SHA-1, RSA-PSS, other ECDSA hashes, inclusive canonicalisation, `URI=""`, more than one reference,
  signatures inside encrypted assertions, other SAML messages, redirect binding signatures, certificate chains.

## 7. Stack
TypeScript, Manifest V3, no runtime dependencies. XML, DER certificate and JWT reading are written in the repository so that
the same code runs in a service worker, the viewer and Node tests.

Dev dependencies: `typescript`, `@biomejs/biome`, `esbuild` (bundles each entry point; needed for the single-file viewer),
`@types/chrome`, `@types/node`, `playwright` (loads the real extension in Chromium; also records the demo).

Chrome and Edge 120+, Firefox 140+. One code base, one manifest per browser family.

## 8. Tests
- `node:test` unit tests for each core module, including failure paths. Keys and certificates for signed messages are
  made in memory while the tests run. Canonicalisation and signatures are also tested with vectors from lxml (libxml2) and
  signxml in `test/fixtures/signatures`.
- Playwright: the built extension in Chromium against a local fake SAML IdP/SP and OIDC provider (ports 18500-18599).
- CI also installs the Firefox build in real Firefox through geckodriver and records a login.

## 9. Release
`release.yml` on a `v*` tag builds `ssotrail-chrome-<v>.zip`, `ssotrail-firefox-<v>.zip` and `ssotrail-viewer.html`, and
attaches them with checksums to a GitHub Release. Store submission is manual.

## 10. Website
`website/`: static landing page for Cloudflare Pages, with a copy of the viewer under `/viewer/`.
