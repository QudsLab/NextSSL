# ORIGIN: r-emblem1056

- SUPERCOP https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz sha256 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- crypto_kem/remblem1056/ref and crypto_stream/aes256ctr/openssl/stream.c, byte-identical
- rng.c is the scheme's seed expander (always seeded before use); system randomness is randombytes (NextSSL shim)
