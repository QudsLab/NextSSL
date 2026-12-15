//! TinySSL: the NextSSL C ABI with the TinySSL profile only (profiles/tinyssl.toml) and TLS 1.3.
//!
//! The same C ABI and header as NextSSL (`nextssl.h`, every function `nextssl_*`); algorithms outside
//! the profile are `NEXTSSL_ERR_UNKNOWN_ALGORITHM`. TLS profiles in this build: tinyssl.

pub use nextssl_ffi::*;
