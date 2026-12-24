# Origin

- Source: https://github.com/crate-crypto/rust-verkle, commit e27b8b4edf1992b4afa636c2fc7983bcc27ddb88
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, `ipa-multipoint/LICENSE`)
- Files: `src/` of `banderwagon`, `ipa-multipoint`, `verkle-db` and `verkle-trie`, verbatim. The four crates are not on
  crates.io, so they are modules of `glue.rs` (`extern crate self as <crate name>` keeps their paths working).
  `ipa-multipoint/src/lib.rs` is not used as a file: its module list and three type aliases are restated in `glue.rs`.
- Banderwagon field and curve arithmetic: `ark-ed-on-bls12-381-bandersnatch`, `ark-ff`, `ark-ec` 0.4 from crates.io.
