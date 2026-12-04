//! Minimal OpenSSL subset as a C library only. This crate has no Rust API: it builds the static library
//! `nextssl_ossl_min` and exports the include directory holding `openssl/*.h` as `DEP_NEXTSSL_OSSL_MIN_INCLUDE`
//! to dependent build scripts.
//!
//! The C files under `upstream/` are OpenSSL (Apache-2.0) copied verbatim from the commit named in
//! `upstream/ORIGIN.md`. `glue/` and `include/` are NextSSL code; see the header comment of each file for what it
//! covers and, deliberately, what it does not. The random source is the caller's entropy callback
//! (`nextssl_ossl_min_rng_set` in `openssl/rand.h`); there is no OpenSSL DRBG.

#![no_std]
