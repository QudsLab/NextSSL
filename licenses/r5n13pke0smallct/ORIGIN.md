# ORIGIN: r5n13pke0smallct

- package: SUPERCOP crypto_encrypt/r5n13pke0smallct (implementation `ref`)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from the extracted package (Makefile, rebuild, build and test files left out)
- license: unknown (per-implementation notices kept in upstream/ where present); NOASSERTION
- XKCP (Keccak) files under upstream/xkcp are CC0, copied verbatim from the closest crate algos/kem/round5/r5n13kem0d.
- rng.c of the package is NOT compiled: randombytes comes from shim.c (the caller's EntropySource).
