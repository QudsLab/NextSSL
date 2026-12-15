# Upstream of crates/nextssl-tls

The TLS 1.3 protocol engine is used unmodified from crates.io, pinned in Cargo.toml / Cargo.lock. Only
`src/` (the CryptoProvider glue onto NextSSL algorithm crates) is NextSSL code.

| crate             | version  | SPDX                          | source                                       |
|-------------------|----------|-------------------------------|----------------------------------------------|
| rustls            | 0.23.49  | Apache-2.0 OR ISC OR MIT      | https://github.com/rustls/rustls             |
| rustls-webpki     | 0.103.17 | ISC                           | https://github.com/rustls/webpki             |
| rustls-pki-types  | 1.16.0   | MIT OR Apache-2.0             | https://github.com/rustls/pki-types          |
| untrusted         | 0.9.0    | ISC                           | https://github.com/briansmith/untrusted      |

Their license files are kept here byte for byte. rustls is built with `default-features = false`
(`std`, `custom-provider`): no ring, no aws-lc-rs, no TLS 1.2.
