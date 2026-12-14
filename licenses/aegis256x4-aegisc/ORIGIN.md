# ORIGIN: aegis256x4-aegisc

- package: libaegis (Frank Denis), the C sources bundled in the Rust crate `aegis` 0.9.20
- source: https://crates.io/api/v1/crates/aegis/0.9.20/download (src/c/libaegis/src), upstream https://github.com/jedisct1/libaegis
- sha256 of aegis-0.9.20.crate: 41585f248ed9406567ae6d61ca2a55ed3dc7348e65203a01229881253acb95e3
- copied: src/include, src/common (without keccak.c, which only the RAF extension uses; kept out of the copy),
  src/aegis128l, src/aegis128x2, src/aegis128x4, src/aegis256, src/aegis256x2, src/aegis256x4; byte-identical
- license: MIT (LICENSE, copied from the crate)
