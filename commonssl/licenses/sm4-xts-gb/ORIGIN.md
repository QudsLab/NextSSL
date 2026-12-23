# ORIGIN: sm4-xts-gb

- https://github.com/openssl/openssl commit a957a4bfc0b9691b20c9036b6ecc110f89f8d15c (Apache-2.0)
- files here (byte-identical, for provenance): crypto/sm4/sm4.c, include/crypto/sm4.h, crypto/modes/xts128gb.c
- the compiled copies of the algorithm are the ones in crates/nextssl-ossl-min/upstream (same commit); this crate compiles only shim.c
