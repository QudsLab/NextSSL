# warp: verbatim upstream

- Upstream: https://github.com/hadipourh/mpt
- Commit: 05a81395d0c3790de0f63e3c4dfcde9075bda4fe
- License: MIT (LICENSE in this folder)
- Files: `verification/warp10r/warp.c` -> `warp.c`. Not modified.
- Algorithm: WARP (SAC 2020), 128-bit block, 128-bit key, 41 rounds. Spec: https://eprint.iacr.org/2020/1320
- Byte order: the first nibble of a byte is its high half
