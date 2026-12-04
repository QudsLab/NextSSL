//! Shared bignum resource, a C library only (no Rust API). Builds the static library `nextssl_bignum`:
//! libtommath copied verbatim from `upstream/` (public domain, see `upstream/ORIGIN.md`) with every external name
//! renamed to `nextssl_ltm_*` by a force-included header, plus NextSSL glue in `glue/` that implements a subset of
//! `<gmp.h>` and `<openssl/bn.h>` by calling libtommath. Exports `include/` as `DEP_NEXTSSL_BIGNUM_INCLUDE`.
//!
//! Consumer: add `nextssl-bignum` as a build-dependency, put `DEP_NEXTSSL_BIGNUM_INCLUDE` first on the C include
//! path (so `#include <gmp.h>` / `<openssl/bn.h>` find these headers) and link `nextssl_bignum` (cargo does it via
//! `links`). The GMP and BN names are macros onto `nextssl_gmp_*` / `nextssl_bn_*`, so consumer sources need no
//! renaming step and no symbol collides with a system GMP or OpenSSL. Coverage: see `bignum_needs.csv`.

#![no_std]
