# ORIGIN: mgm 0.4.6 (RustCrypto), vendored

- https://static.crates.io/crates/mgm/mgm-0.4.6.crate, sha256 7aebfa88892a4fddfcc4104d1766aaf2054295d13333867cb3a6c2552a15de2f
- src/ and the license files byte-identical. Cargo.toml: `subtle = ">=2, <2.5"` changed to `"2"` (it conflicted with the
  workspace's subtle 2.6), dev-dependencies removed, `cpufeatures = "0.2"` changed to `"0.3"` (0.2.17's `new!` macro expands to the
  deprecated `u8::max_value()`, a warning in every build; the `new!`/`get()` API mgm uses is the same in 0.3). No source change.
