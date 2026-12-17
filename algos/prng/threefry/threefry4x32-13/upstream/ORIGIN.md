# threefry4x32-13: Random123 (verbatim)

- Upstream: https://github.com/DEShawResearch/random123
- Commit: 9545ff6413f258be2f04c1d319d99aaef7521150
- License: BSD-3-Clause (LICENSE)
- Files: include/Random123/philox.h, threefry.h, array.h and features/*.h. Not modified. The generator is header-only; shim.c instantiates `threefry4x32_R(13, ...)`. Every global is renamed `nextssl__threefry4x32_13__*` by build.rs.
