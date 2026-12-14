# SUPERCOP test harness (verbatim)

harness/try-anything.c, harness/include/try.h and harness/crypto_*/try.c are copied unchanged from
https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz (sha256 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288),
D. J. Bernstein, public domain.

primitives.json is generated from the same SUPERCOP tree: for every NextSSL algorithm taken from SUPERCOP, the primitive's
api.h sizes and its published `checksumsmall` (the checksum SUPERCOP's own test prints with -DSMALL).
tools/supercop_try.py builds try.c + try-anything.c per algorithm against libnextssl_ffi through shim.c and compares.

knownrandombytes.c (SUPERCOP knownrandombytes/) and crypto_rng_chacha20_rng.c (SUPERCOP crypto_rng/chacha20/ref/rng.c),
verbatim from the same tree, public domain: SUPERCOP's deterministic randombytes for the public-key operations
(ChaCha20 from an all-zero key; each block's first 32 bytes are the next key, the other 736 are output).
crates/nextssl-registry/tests/supercop.rs follows crypto_kem/crypto_sign/crypto_encrypt try.c with this generator
through the registry (the C ABI cannot take a caller's random generator).
