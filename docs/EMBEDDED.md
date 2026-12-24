# TinySSL on microcontrollers (no_std)

`crates/tinyssl-nostd` builds the TinySSL core algorithms for targets without an operating system: `#![no_std]` plus
`alloc`. It compiles the same adapter source as the full library (each algorithm's `glue.rs`), so there is no second
implementation to keep in step. It is a crate in this repository; no package of it is published.

## What it needs from you

- A global allocator (`alloc` is used for keys, outputs and work memory).
- An entropy source for key generation, signing and encapsulation: implement `nextssl_core::EntropySource` over the
  chip's random number generator. There is no built-in one, and a failing source is an error, never zeros.

## What is in it

One cargo feature per algorithm; `default = ["all"]`. With `default-features = false` only the named ones are compiled:

```toml
[dependencies]
tinyssl-nostd = { path = "crates/tinyssl-nostd", default-features = false, features = ["aes-256-gcm", "ml-kem-1024"] }
```

The ids are listed under `[features]` in [its Cargo.toml](../crates/tinyssl-nostd/Cargo.toml).

## What is left out, and why

| Left out | Reason |
|---|---|
| `os-entropy` | there is no operating system to ask |
| TLS 1.3 | the protocol engine (rustls) is used with `std` here |
| `sha512`-style fast variants (`-ossl`, `-linux`, `-avx2`, ...) | desktop assembly; the portable crate of the same id is used |
| `blake2b-512`, `aegis256`, `ctr-drbg-aes256`, `hash-drbg-sha512` | their upstream crate or C code is not built without `std` yet |
| `aes-256-kw`, `aes-256-cmac`, XMSS, the composite signatures and the other ids added in 0.0.4 | not wired into this crate yet |

Password hashes need the memory their parameters ask for: Argon2id and scrypt defaults do not fit a small chip, so pass
parameters that do. This crate is not constant-time tested on any microcontroller.
