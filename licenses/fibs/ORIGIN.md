# ORIGIN: kpqc-fibs

- package: NIST submission package kpqclib-sign.zip
- source URL: https://github.com/kpqclib/kpqclib
- sha256: 0000000000000000000000000000000000000000000000000000000000000000
- parameter set directory: FIBS
- copied verbatim (whole top-level subtree)
- license: NOASSERTION unless the package states one

## CGLhash sources (added 2026-11-29)

upstream/FIBS/cglhash/{cglhash.c,config.h,ec_isogeny.c,fpx.c,internal.h,P610/*} copied byte-identical from the same commit (c702522b..., crypto_sign/FIBS/cglhash). random/ and sha3/ are not compiled: randombytes comes from shim.c and CGLhash uses no SHAKE. Only the x86-64 assembly field backend ships in the package, so the build wires it for x86-64 Linux only.

## Portable field backend (added 2026-11-30)

- upstream/FIBS/cglhash/P610/generic/fp_generic.c: byte-identical copy of src/P610/generic/fp_generic.c of microsoft/PQCrypto-SIDH
  (https://github.com/microsoft/PQCrypto-SIDH) commit 98a028a473, license MIT (LICENSE-PQCrypto-SIDH next to it). Why this file: the
  package's Makefile builds the field with `cglhash/P610/generic/fp_generic.c` when USE_OPT_LEVEL=_GENERIC_, but the package does not
  ship that file; CGLhash's P610 field code (P610.c, P610_internal.h, AMD64/fp_x64.c) is the same SIDH v3 code family and uses the same
  names (p610, p610x2, p610x4, p610p1, digit_t, ADDC/SUBC/MUL macros), so the generic backend of the original library fits.
  Not byte-compared against a CGLhash-specific variant (none exists in any package we have).
- upstream/FIBS/cglhash/random/random.h: copied byte-identical from the same kpqclib commit (cglhash.c includes it; random.c itself is
  not compiled, randombytes comes from shim.c).
