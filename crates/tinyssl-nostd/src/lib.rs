//! TinySSL core algorithms for `no_std` + `alloc` targets (microcontrollers).
//!
//! One constructor per algorithm id (`-` written as `_`), each returning the same trait object as the registry crate.
//! The adapter source is the registry crate's `glue.rs` (see `build.rs`). The caller supplies the global allocator and,
//! for key generation, the entropy source. No TLS and no operating-system entropy. See `docs/EMBEDDED.md`.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub use nextssl_core as core_api;

include!(concat!(env!("OUT_DIR"), "/adapters.rs"));
