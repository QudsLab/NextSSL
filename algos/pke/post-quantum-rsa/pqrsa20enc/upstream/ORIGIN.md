# ORIGIN: pqrsa20enc

- package: NIST PostQuantum_RSA Reference_Implementation/encrypt/pqrsa20 (NIST round-1 package, D:\Dev\kat_work\dl4\x\PostQuantum_RSA_Enc\PostQuantum_RSA\Reference_Implementation)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from the extracted package (Makefile, rebuild, build and test files left out)
- license: unknown (per-implementation notices kept in upstream/ where present); NOASSERTION
- XKCP (Keccak) files under upstream/xkcp are CC0, copied verbatim from the closest crate algos/kem/round5/r5n13kem0d.
- AEAD: SUPERCOP crypto_aead/aes256gcmv1/opensslnew (encrypt.c, decrypt.c, api.h) copied verbatim into upstream/aead; OpenSSL EVP AES-256-GCM, served by nextssl-ossl-min.
- rng.c of the package is NOT compiled: randombytes comes from shim.c (the caller's EntropySource).

Directory `aux/` of the upstream is stored as `auxdir/` (`aux` is a reserved device name on Windows, git there cannot store it). File contents are unchanged; no source includes the directory name.
