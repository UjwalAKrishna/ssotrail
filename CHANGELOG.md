# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the project uses Semantic Versioning.

## [1.0.0] - 2026-12-29

First version, to be released as 1.0.0.

### Added

- read SAML and OpenID Connect messages, check them and mask secrets (#2)
- record logins in Chrome, Edge and Firefox, and show them in a viewer (#4)
- compare two traces, export masked files, open SAML-tracer exports (#4)
- build release archives and the single-file viewer (#5)
- add sample traces (#6)
- add website with the viewer (#8)

- verify SAML response signatures against the certificate in the message or the one your app trusts, and warn when a signature does not cover an assertion (#10)
- load the expected certificate or metadata from a file (#10)

### Changed

- take only the identity provider's signing certificates from metadata (#10)

### Fixed

- read the message as it was sent from SAML-tracer exports, not its decoded copy (#10)
- mask addresses that have no host (#3)
