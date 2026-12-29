Test vectors from libraries that share no code with ssotrail. `make.py` wrote them with lxml (libxml2) and signxml.

- `canonical.json`: XML and its exclusive canonical form.
- `signed.json`: SAML responses, base64 encoded, with the certificate inside. The messages are made up, the certificates
  say `TEST ONLY`, and the private keys existed only while the script ran.
