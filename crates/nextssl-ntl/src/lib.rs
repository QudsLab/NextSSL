//! Shared C++ resource, no Rust API: the static library `nextssl_ntl` (NTL 11.5.1, `upstream/`, verbatim, LGPL-2.1+),
//! built without GMP, gf2x or threads. The namespace `NTL` is renamed to `nextssl__NTL` by `compat/NTL/mach_desc.h`.
//!
//! Consumer: depend on `nextssl-ntl`, add `DEP_NEXTSSL_NTL_COMPAT` then `DEP_NEXTSSL_NTL_INCLUDE` to the C++ include
//! path and `extern crate nextssl_ntl as _;` so that the library is linked. Only algorithms behind the `copyleft`
//! feature may use it.

#![no_std]
