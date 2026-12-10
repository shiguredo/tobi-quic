# tobi_crypto

This crate provides aws-lc-rs based cryptographic primitives for tobi-quic: QUIC packet protection (AEAD, header protection, Initial keys, Retry, and Stateless Reset) and AES-256-GCM address validation tokens. The token encryption key is derived from the configured 32-byte HMAC key with HMAC-SHA256, and the address information is never included in plaintext.

## License

This project is licensed under the [Apache-2.0 License][license-url].

[license-url]: https://www.apache.org/licenses/LICENSE-2.0
