# Contributing to ssotrail

Thanks for considering a contribution. This document covers local setup, the branch and commit conventions, and how to open a pull request.

## Setup

Requirements: Node.js 22.18 or newer, npm, and OpenSSL on PATH (the tests create certificates with it).

```sh
git clone https://github.com/UjwalAKrishna/ssotrail.git
cd ssotrail
npm ci
```

Before opening a pull request, run the same checks CI runs:

```sh
npm run lint
npm run typecheck
npm run build
npm test
npx playwright install chromium
npm run test:e2e
```

All must pass. `npm run test:firefox` needs Firefox and geckodriver on PATH; CI runs it on Linux.

To try a change by hand, run `npm run build` and load `dist/chrome` as an unpacked extension.

## Branches

Branch from `develop` and use one of these prefixes, followed by a short kebab-case description:

- `feat/` for new behaviour
- `fix/` for bug fixes
- `core/` for foundational repository and tooling work
- `docs/` for documentation changes
- `chore/` for maintenance that does not change behaviour
- `refactor/` for internal restructuring without behaviour changes

Example: `fix/parse-single-quoted-attributes`.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short imperative summary>
```

- Keep each commit to one logical change.
- Use a lower-case subject with no trailing full stop.
- Add a body only when the reason for the change is not obvious from the subject.

Examples:

```
feat(checks): explain a missing recipient
fix(xml): accept single quoted attributes
docs(readme): document the masked export
```

## Pull requests

- Open pull requests against `develop`, not `main`.
- Keep pull requests focused. Split unrelated changes into separate pull requests.
- Describe what changed and how you tested it. The pull request template lists the expected sections.
- Make sure CI passes before requesting review.

## Scope

ssotrail is intentionally small. It records one login, explains it and exports a masked trace. It does not modify, forge or replay anything, and changes in that direction will not be accepted. Features outside the scope described in [SPEC.md](SPEC.md) are unlikely to be accepted. Open an issue to discuss a proposal before writing code.

## Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
