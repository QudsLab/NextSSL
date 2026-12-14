# ml-kem-1024-libcrux

Fast variant of `ml-kem-1024`: upstream Rust crate `libcrux-ml-kem` =0.0.13 (Apache-2.0,
Cryspen; verified with hax/F*). Runtime AVX2 / NEON dispatch, portable fallback. KATs: NIST ACVP (same
files as ml-kem-1024); differential test against ml-kem-1024.
