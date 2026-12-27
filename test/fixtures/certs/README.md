Self-signed test certificates made with OpenSSL (`openssl req -x509 -newkey rsa:2048 -not_before ... -not_after ...`).
The private keys were thrown away. The fake identity provider only embeds these certificates; its signature values are
not real signatures, because ssotrail does not verify them.
