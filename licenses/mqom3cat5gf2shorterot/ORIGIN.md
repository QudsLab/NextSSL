# ORIGIN: mqom3cat5gf2shorterot

- package: SUPERCOP crypto_sign/mqom3cat5gf2shorterot
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_sign/mqom3cat5gf2shorterot
- license: unknown (per-implementation notices kept in upstream/ where present)

## XKCP support files (fix156)

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288), directory k/lib/:
high/Keccak/FIPS202/{KeccakHash,SimpleFIPS202}.{c,h}, high/Keccak/KeccakSponge.{c,h,inc}, low/KeccakP-1600/plain-64bits/{KeccakP-1600-opt64.c,KeccakP-1600-SnP.h},
plain-64bits/u6/KeccakP-1600-opt64-config.h, low/KeccakP-1600/common/*.macros, low/common/SnP-Relaned.h, common/{align,brg_endian}.h.
License: CC0 / public domain (XKCP, Keccak Team), plus BSD notice in brg_endian.h. NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/sha3/*.h, compat/libkeccak.a.headers/*.h.

## XKCP times4 fallback (fix156)

Also verbatim from SUPERCOP k/lib: low/KeccakP-1600-times4/fallback-on1/{KeccakP-1600-times4-SnP.h,KeccakP-1600-times4-on1.c} and low/common/PlSnP-Fallback.inc, in upstream/xkcp/ (4-way Keccak on top of the plain 1-way permutation; SUPERCOP's libkeccak.a would otherwise provide this).

## times8 sources not built (fix156)

build.rs does not compile opt/KeccakHashtimes8.c and opt/KeccakSpongetimes8.c: they only provide the optional native AVX-512 8-way Keccak path
(guarded by XKCP_has_KeccakP1600times8, which this package's config.h leaves undefined) and hit an #error otherwise. xof.h falls back to the 4-way path.

## Public API namespace (fix156)

upstream api.h re-#defines crypto_sign_signature/crypto_sign_verify via MQOM_PUBLIC_API_NAMESPACE(x) (SUPERCOP supplies it), which would override the symbol-rename header and leave them unprefixed. build.rs defines it on non-MSVC targets as `nextssl__mqom3cat5gf2shorterot__##x`, i.e. exactly the renamed export.
