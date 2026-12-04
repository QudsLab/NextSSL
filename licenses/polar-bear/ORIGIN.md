# ORIGIN: polar-bear

- package: eSTREAM submission p2ciphers_polarbear_polarbear_p2source.zip
- source URL: https://www.ecrypt.eu.org/stream/p2ciphers/polarbear/polarbear_p2source.zip
- local file: p2ciphers_polarbear_polarbear_p2source.zip
- sha256: 4cc7c43bcde6533d6bf6ea9f42fe9c192252d3abeb8f5cc0e7c1c89cd5139c3d
- directory: p2ciphers_polarbear_polarbear_p2source
- framework headers ecrypt-config.h, ecrypt-machine.h, ecrypt-portable.h are not in the package; copied byte-identical from the eSTREAM framework copy in algos/stream/cryptmt/cryptmt/upstream
- copied verbatim
- license: NOASSERTION (no license file in the package)
- note: Polar Bear (AES + Whirlpool tables); package has no ecrypt-portable.h, framework headers added from the cryptmt eSTREAM framework copy

## cryptoint (added 2026-11-29 to fix build)

upstream/cryptoint/ holds the verbatim cryptoint files (crypto_uint16/32/64 headers, optblocker sources, LICENSE) from the same pinned SUPERCOP package (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288), copied byte-identical from the dragon crate; ecrypt-portable.h of this package needs crypto_uintNN_load/store. Public domain. estream-functions.h (byte-identical SUPERCOP copy, needed by ecrypt-sync.h) is in compat/.
