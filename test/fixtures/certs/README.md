`openssl.pem` is a self-signed test certificate made with OpenSSL (`openssl req -x509 -newkey rsa:2048 -not_before ...
-not_after ...`). Its private key was thrown away. It shows that certificates from another tool can be read.

The certificates that sign messages in the tests are made while the tests run, in `test/support/pki.ts`.
