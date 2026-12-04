# ORIGIN: tpypy

- package: SUPERCOP supercop-20261018 (eSTREAM import)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz#crypto_stream/tpypy/e/tpypy
- local file: supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- directory: supercop-20261018/crypto_stream/tpypy/e/tpypy/e
- framework headers ecrypt-config.h, ecrypt-machine.h, ecrypt-portable.h are not in the package; copied byte-identical from SUPERCOP include/ (9a44c3e6)
- copied verbatim
- license: NOASSERTION (no license file in the package)
- note: TPYPY from the SUPERCOP eSTREAM import (e/tpypy/e), key/IV = CRYPTO_KEYBYTES/NONCEBYTES of its api.h; framework headers from SUPERCOP include/

## cryptoint (added 2026-11-29 to fix build)

upstream/cryptoint/ holds the verbatim cryptoint files (crypto_uint16/32/64 headers, optblocker sources, LICENSE) from the same pinned SUPERCOP package (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288), copied byte-identical from the dragon crate; ecrypt-portable.h of this package needs crypto_uintNN_load/store. Public domain. estream-functions.h (byte-identical SUPERCOP copy, needed by ecrypt-sync.h) is in compat/.
