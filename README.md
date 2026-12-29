<img src="assets/logo.svg" alt="" width="240">

# ssotrail

Browser extension that records one SAML or OpenID Connect login, says in plain words what went wrong, and exports a trace with the secrets masked.

[![CI](https://img.shields.io/github/actions/workflow/status/UjwalAKrishna/ssotrail/ci.yml?branch=main&label=CI)](https://github.com/UjwalAKrishna/ssotrail/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/UjwalAKrishna/ssotrail)](https://github.com/UjwalAKrishna/ssotrail/releases/latest)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

**Install:** unpack `ssotrail-chrome-1.0.0.zip` from the [latest release](https://github.com/UjwalAKrishna/ssotrail/releases/latest), then choose the folder with "Load unpacked" on `chrome://extensions`. [Firefox and Edge](#install)

[![ssotrail records a failed SAML login and reports that the audience is wrong](assets/demo.gif)](assets/demo.mp4)

Social preview image: [assets/og-preview.png](assets/og-preview.png)

## Quick start

1. Open the page where the login starts. Click the ssotrail icon, then **Record this tab**.
2. Sign in as usual.
3. Click the icon again, then **Stop and show the trace**.

The findings are at the top, the timeline and every decoded message below:

```text
Problem  The assertion is for a different app
         Audience is http://app.localhost:18500/metadata/, but the app calls itself
         http://app.localhost:18500/metadata. Set the audience (SP entity ID) in the
         identity provider to exactly that value, including case and trailing slash.
```

To look around without a login, open `ssotrail-viewer.html` from the release and choose a sample, or open a file from [examples/](examples).

Record only logins that you are allowed to inspect, with accounts that are yours or that you were given for testing.

## Install

ssotrail is not in the browser stores yet.

| Browser | Steps |
| :-- | :-- |
| Chrome, Edge 120+ | Unpack `ssotrail-chrome-1.0.0.zip`. On `chrome://extensions` or `edge://extensions`, switch on Developer mode, press **Load unpacked** and choose the folder |
| Firefox 140+ | On `about:debugging#/runtime/this-firefox`, press **Load Temporary Add-on** and choose `ssotrail-firefox-1.0.0.zip`. Firefox removes it when it closes |
| Viewer only | Open `ssotrail-viewer.html` in a current browser. It works offline |

From source, with Node.js 22.18 or newer:

```sh
git clone https://github.com/UjwalAKrishna/ssotrail.git
cd ssotrail
npm ci
npm run build
```

Then load `dist/chrome` unpacked, or `dist/firefox/manifest.json` as a temporary add-on.

## What it checks

| SAML | OpenID Connect and OAuth |
| :-- | :-- |
| Status code of the identity provider | Error codes, in words |
| Audience against the app's entity ID | `redirect_uri` refused, or different from the callback |
| `NotBefore` and `NotOnOrAfter` by the app's clock, clock skew | `state` missing, dropped or mixed up |
| `Destination`, `Recipient`, `InResponseTo`, issuer | `nonce` present, and equal in the ID token |
| Signature present, valid, and covering what the app reads; weak algorithm | PKCE used, its method, and whether the verifier fits |
| Certificate expired, not yet valid, or not the one you expect | ID token audience, issuer and lifetime |
| `RelayState` unchanged | Client secret in the browser, failed token request |

To check the certificate, paste or load the one your app trusts (PEM or metadata XML) under "Compare with the certificate your app trusts".

### Signature check

For a SAML response, ssotrail recomputes the digest of the signed element and checks the signature value, and tells these cases apart:

| Result | Meaning |
| :-- | :-- |
| Valid | The content is unchanged and the signature fits. Without the certificate your app trusts, this is only true for the certificate in the message, which anyone can choose |
| Content was changed after signing | The digest differs. Often a proxy or plug-in that rewrites the XML |
| Does not match the certificate | The signature value was made with another key |
| Signed with a different certificate | The signature is intact, but not made with the certificate you expect |
| Does not cover what the app may read | An assertion without a signature sits next to a signed element: the shape of a signature wrapping attack |
| Not checked, or partly checked | The finding names the algorithm or transform that is not supported |

Supported: RSA with SHA-256, SHA-384 and SHA-512, ECDSA with SHA-256 on P-256, P-384 and P-521, digests with SHA-256, SHA-384 and SHA-512, the enveloped signature transform, and exclusive canonicalisation with or without a prefix list. Not checked: SHA-1, RSA-PSS, inclusive canonicalisation, signatures inside encrypted assertions, signed login and logout requests, the `Signature` parameter of the redirect binding, certificate chains and revocation, and ID tokens. A masked trace carries the results along, because its content no longer has the signed bytes.

## Compare two logins

Open the failed trace, press **Compare with a good trace** and choose a file from a login that worked. IDs, times and tokens differ in every login, so they are not counted. Try it with `examples/good-login.json` and `examples/wrong-audience.json`.

## Share a trace

**Export** writes a JSON file in which only fields known to be harmless keep their value. Everything else becomes a tag such as `MASKED-3f9a01c2`. Equal values get the same tag within one file, so a reader can still see that two states match. The findings are worked out before masking and travel with the file.

A masked file still shows host names, paths, entity IDs, client IDs, certificates, attribute names and times. Read it before you send it. An unmasked export needs an extra tick, and its name ends in `-UNMASKED.json`: anyone who has it may be able to sign in as you until the tokens expire.

The viewer also opens the JSON files that [SAML-tracer](https://github.com/SimpleSAMLphp/SAML-tracer) exports.

## Privacy and permissions

- Nothing leaves the browser. There is no server, no telemetry and no remote code, and the content security policy of the extension pages blocks network requests.
- Requests are observed only while you record, and only for the recorded tab and windows it opens.
- The trace stays in the browser's memory until the next recording or until the browser closes.
- Cookies, request headers and response bodies are not recorded. Other form fields, such as passwords, are kept by name only.

| Permission | Why |
| :-- | :-- |
| Access to all sites | A login can cross any host, and the browser shows a request only to extensions with access to it |
| `webRequest` | Reads the login messages, the response status, and the `Location` and `Date` headers. It cannot block or change requests |
| `webNavigation` | Notices windows that the login opens |
| `storage` | Holds the recording in memory |

## Limits

- The signature check is a diagnosis of a captured message. It does not show what your app verified, and a trace without findings is not proof that a login is secure.
- The signature of an ID token is not verified.
- It does not decrypt encrypted assertions, and it cannot change, forge or replay anything.
- Only traffic in the browser is visible. Token requests made by a server or a service worker, artifact resolution and the app's own log are not.
- WS-Federation is not supported.
- A recording stops growing at 500 requests or 8 MB, and the trace says so.
- Edge uses the Chrome build and has not been tested separately.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and checks, [SPEC.md](SPEC.md) for the design, and [scripts/demo/README.md](scripts/demo/README.md) for the demo media. Report security problems as described in [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE)
