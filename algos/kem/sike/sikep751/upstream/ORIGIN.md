# ORIGIN: sikep751

- package: SUPERCOP crypto_kem/sikep751 (Microsoft SIKE round 3 code), variant `arm` (generic C, no assembly)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_kem/sikep751/arm
- license: MIT (Microsoft Corporation and the SIKE team); upstream/LICENSE is SIKE/License.txt from the NIST round 3 package SIKE-Round3.zip (sha256 0c81c1c1c973b197331d49626b993a7b63309dffe5113fa3029ea4fd8f741778), verbatim
- the same code is in the NIST round 3 package (SIKE/Reference_Implementation); SUPERCOP's copy was used.
- SECURITY: SIKE is broken (Castryck-Decru 2022, key recovery in polynomial time). Tier `broken`, reachable only through nextssl_root_*.
