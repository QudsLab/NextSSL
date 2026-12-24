# ORIGIN: des-pcbc

- https://github.com/openssl/openssl commit a957a4bfc0b9691b20c9036b6ecc110f89f8d15c (Apache-2.0)
- files here (byte-identical): crypto/des/pcbc_enc.c, compiled by this crate. It includes des_local.h and the
  OpenSSL internal headers from crates/nextssl-ossl-min/upstream (same commit), and calls the DES of
  nextssl-ossl-min (DES_encrypt1).
