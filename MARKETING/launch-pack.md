# Launch pack

Post only after the repository is public, the release exists and the site is deployed. Fill in every bracketed placeholder, or delete the sentence.

## Product Hunt

Tagline (under 60 characters):

> See why the SAML or OpenID Connect login failed

Description:

> ssotrail is a browser extension that records one single sign-on login, puts SAML and OpenID Connect steps on one timeline and says in plain words what is wrong. Compare with a login that worked, then export a trace with secrets masked. Open source, MIT, nothing leaves the browser.

First comment:

> Hi, I made ssotrail. [Your own experience here.]
>
> A failed login usually ends on a page that says "invalid response". The reason is somewhere in the redirects: an audience with one extra slash, a certificate that expired, two tabs that overwrote each other's PKCE verifier.
>
> ssotrail records the tab while you sign in and checks those things. The file you export is masked by an allow-list, so a field it does not know is masked too.
>
> It checks the signature of SAML responses but not of ID tokens, and it does not decrypt assertions, so it is a debugging aid and not a security scanner.

Gallery captions:

1. What is wrong, and what to change
2. Every step in order, decoded
3. A failed login next to one that worked
4. Export with secrets masked

## Hacker News

Title:

> Show HN: Ssotrail – record a SAML or OIDC login and see why it failed

First comment:

> It is a Manifest V3 extension with no runtime dependencies. While you record, it listens to webRequest for one tab and the windows it opens, picks out SAML and OAuth parameters, and runs a set of checks over them: audience, validity by the server's Date header, InResponseTo, state, nonce, PKCE and so on.
>
> Masking was the part I spent the most care on. It is an allow-list, and tags are random and not hashes, so a short value cannot be guessed from its tag. PKCE can only be checked with the real verifier, so findings are worked out before masking and stored in the file.
>
> Limits: no ID token signature verification, no decryption, nothing server-side, no WS-Federation. It needs access to all sites, because a login can go to any host.
>
> SAML-tracer is the established tool for SAML and ssotrail opens its exports. There is also an SSO Tracer add-on for Firefox that covers both protocols.
>
> [Your own reason for building it.] I would like to hear about failures it explains badly.

## Reddit

Read each subreddit's rules on self-promotion before posting; they change.

### r/sysadmin (check the self-promotion rules)

Title: How do you hand a failed SAML login to a vendor without sending live tokens?

> Vendors ask for a HAR file or a SAML trace, and both can contain a valid assertion. I wrote an open source extension that records one login, decodes it and exports it with tokens, names and attribute values masked. Host names, entity IDs and certificates stay readable, so you still have to read the file before sending it.
>
> How do you handle this today?
>
> [repository link]

### r/webdev (check the self-promotion rules)

Title: A recorder for OpenID Connect logins that tells you when PKCE or state got mixed up

> Two logins at once can overwrite each other's stored verifier, and all you see is `invalid_grant`. ssotrail records the browser side of the flow and checks state, nonce, redirect_uri and the PKCE verifier. It cannot see token requests made by your server.
>
> [repository link]

## X

1. "Invalid SAML response." Which part? ssotrail records one login in your browser and tells you: wrong audience, expired certificate, clock skew, reused request. #saml #opensource
2. OpenID Connect and OAuth are on the same timeline: state, nonce, redirect_uri, PKCE.
3. Compare a failed login with one that worked. IDs and times are left out, so the real difference stands out.
4. Exports are masked by an allow-list. Nothing leaves the browser.
5. It checks SAML response signatures. It does not verify ID tokens or decrypt assertions. Try the viewer with a sample: [site link]

## LinkedIn

> Single sign-on problems often turn into long ticket threads, because the error page does not say what is wrong and the evidence contains live tokens.
>
> I built ssotrail, an open source browser extension that records one SAML or OpenID Connect login, explains it in plain words and exports a trace with the secrets masked, ready to review and send.
>
> It is a debugging aid. It does not verify ID token signatures, and it cannot see what happens between servers.
>
> [Your own experience here.]
>
> [repository link]
>
> #opensource #sso #identity #developertools

## Directories

Verify before submitting that each still accepts submissions at no cost.

| Directory | Note |
| :-- | :-- |
| AlternativeTo | Add it next to SAML-tracer (verify) |
| DevHunt | Launches for developer tools (verify) |
| Uneed | Product launches, free queue (verify) |
| Peerlist Launchpad | Weekly project launches (verify) |
| LibHunt | Indexes open source projects (verify) |

## Awesome lists

Read each list's contribution guide first. One pull request per list.

> [ssotrail](https://github.com/UjwalAKrishna/ssotrail) - Browser extension that records a SAML or OpenID Connect login and explains why it failed.

| List | Note |
| :-- | :-- |
| `kdeldycke/awesome-iam` | Covers SAML, OAuth and OpenID Connect (verify that it lists debugging tools) |

## Alternatives, for answering questions

- SAML-tracer records SAML and WS-Federation messages in Firefox and Chrome. It is well established.
- SSO Tracer is a Firefox add-on for SAML and OpenID Connect.
- Browser developer tools show every request, without decoding or checks.

What ssotrail adds is plain-language checks, comparison with a good login, and an allow-list masked export. Do not claim that nothing else does any of this.
