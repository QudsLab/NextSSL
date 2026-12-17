# robin-star: FELICS reference implementation (verbatim)

- Upstream: https://github.com/cryptolu/FELICS
- Commit: 4f07ea33d8304ab02d227eec92be0c0c73893a2b
- License: GPL-3.0 (LICENSE in this folder), so the crate is behind the `copyleft` feature.
- Files: `block_ciphers/source/ciphers/RobinStar_128_128_v01/source/` -> `source/`, `block_ciphers/source/common/cipher.h` -> `common/cipher.h`. Not modified.
- Built with `PC` defined (FELICS's PC target) and `ALIGNED` defined empty (the GCC alignment attribute is only a speed hint and MSVC has no `__attribute__`). Every global is renamed `nextssl__robin_star__*` by build.rs.
- Algorithm: Robin* (tweaked Robin constants), 128-bit block, 128-bit key. Spec: https://eprint.iacr.org/2015/1124
