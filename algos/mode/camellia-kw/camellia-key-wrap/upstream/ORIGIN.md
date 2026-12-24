# ORIGIN: camellia-key-wrap

- https://github.com/openssl/openssl commit a957a4bfc0b9691b20c9036b6ecc110f89f8d15c (Apache-2.0), the commit of nextssl-ossl-min
- files here (byte-identical): crypto/modes/wrap128.c, crypto/camellia/camellia.c, crypto/camellia/cmll_misc.c, crypto/camellia/cmll_local.h, include/openssl/camellia.h. Compiled by this crate with OpenSSL's internal headers from
  crates/nextssl-ossl-min (shadow/, upstream/include).
