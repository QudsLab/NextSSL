# simeck-48: verbatim upstream

- Upstream: https://github.com/bozhu/Simeck
- Commit: c48011a37a84792afff20b415fffa817e7b0212e
- License: MIT (LICENSE in this folder)
- Files: `c/simeck48.h` -> `simeck48.h`. Not modified.
- Algorithm: Simeck48/96 (CHES 2015), 48-bit block, 96-bit key, 36 rounds. Spec: https://eprint.iacr.org/2015/612
- Byte order: big-endian numbers
- The upstream has encryption only; decryption in shim.c runs the upstream round macro with the round keys reversed.
