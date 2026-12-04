# ORIGIN: smaugt3

- package: SUPERCOP crypto_kem/smaugt3
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_kem/smaugt3
- license: NOASSERTION (supercop; designers' repos believed MIT, unconfirmed) (final_list.csv)
- KAT source named in the import list: none confirmed (KpqC submission KATs not obtained; supercop checksums are same-package)

## cryptoint support files

upstream/cryptoint/ holds verbatim files from the SUPERCOP-pinned cryptoint library (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288, directory cryptoint/): crypto_int16.h, int16_optblocker.c, crypto_int64.h, int64_optblocker.c, crypto_uint16.h, uint16_optblocker.c, crypto_uint64.h, uint64_optblocker.c, crypto_uint8.h, uint8_optblocker.c. Public domain (LicenseRef-PD-hp). It precedes compat/ on the include path.
