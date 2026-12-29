# Distribution plan

Work through the steps in order. Items marked "verify" depend on a third party and were not tested.

## Before anything else: the name

On 2026-12-27 the npm name `ssotrail` was unclaimed, a GitHub search found no repository with it, a web search found no extension with it, and `ssotrail.pages.dev` did not resolve. Search the three stores again before submitting.

## Repository metadata

Description (under 160 characters):

> Browser extension that records one SAML or OpenID Connect login, explains what went wrong and exports a trace with secrets masked.

Topics: `saml`, `openid-connect`, `oidc`, `oauth2`, `sso`, `single-sign-on`, `pkce`, `browser-extension`, `chrome-extension`, `firefox-addon`, `manifest-v3`, `debugging`, `developer-tools`, `identity`, `typescript`

## 1. Make the repository public

- [ ] Check the history for anything that should not be public
- [ ] Settings > General > Change visibility
- [ ] Enable private vulnerability reporting (SECURITY.md points to it)

## 2. Release v1.0.0

`release.yml` needs no secrets. It has never run.

- [ ] In a pull request to `develop`, change `[Unreleased]` in `CHANGELOG.md` to `[1.0.0] - <date>`
- [ ] Open a pull request from `develop` to `main` and merge it after CI passes
- [ ] Tag `main`:

```sh
git checkout main && git pull
git tag v1.0.0
git push origin v1.0.0
```

- [ ] Check that the release has two zip files, `ssotrail-viewer.html` and `SHA256SUMS`
- [ ] Install both zip files by the steps in the README

## 3. Try it on real logins

The automated tests use fake providers. Before asking strangers to use it:

- [ ] Record one SAML and one OpenID Connect login with a provider you have a test account for
- [ ] Do the same in Edge, and with the toolbar popup in Firefox
- [ ] Read the masked export line by line for anything that should not be there
- [ ] Open a file exported by the current SAML-tracer

## 4. Cloudflare Pages

- [ ] Deploy from `main`:

```sh
npx wrangler login
npx wrangler pages project create ssotrail --production-branch main
npx wrangler pages deploy website --project-name ssotrail
```

- [ ] Check that the address is `https://ssotrail.pages.dev`. If not, replace it in `website/`, `package.json` and these documents
- [ ] Open the viewer on the site and check that the sample loads and that the response header blocks connections
- [ ] When CSS, JS or media change later, raise the `?v=` numbers in `website/index.html`

## 5. Browser stores

All three review extensions that ask for access to all sites more closely. Fees and rules: verify on each store.

| Store | File | Needs |
| :-- | :-- | :-- |
| Chrome Web Store | `ssotrail-chrome-1.0.0.zip` | Developer account with a one-time fee (verify) |
| Microsoft Edge Add-ons | `ssotrail-chrome-1.0.0.zip` | Partner Center account (verify) |
| Firefox Add-ons | `ssotrail-firefox-1.0.0.zip` | Mozilla account; the code is bundled, so provide the source and the build steps `npm ci && npm run build` (verify) |

Single purpose:

> Records one single sign-on login that the user starts, and explains the SAML and OpenID Connect messages in it.

Permission reasons:

- Access to all sites: a login moves between an app and an identity provider on any host, and the browser shows requests only for hosts the extension has access to. Requests are read only while the user records.
- `webRequest`: reads login parameters, the response status, and the `Location` and `Date` headers of the recorded tab.
- `webNavigation`: finds windows opened by the recorded tab, because many logins use one.
- `storage`: keeps the recording in session memory.

Data use: a recording contains authentication information. It is processed on the device and is not sent anywhere. Answer the data forms with that in mind (verify how each store words it). A privacy policy page may be required; the README section "Privacy and permissions" has the facts.

- [ ] Screenshots at 1280x800: findings, timeline with a decoded message, comparison, export dialog
- [ ] After approval, put the store links into the README, the website and the launch posts, and replace the install steps

## 6. Social preview

- [ ] Settings > General > Social preview, upload `assets/og-preview.png`

## 7. Announce

Use `launch-pack.md` only after steps 1 to 4, and preferably after step 5. Post on one channel at a time and stay around to answer.
