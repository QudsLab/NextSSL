# threefry4x64-72: Random123 (verbatim)

- Upstream: https://github.com/DEShawResearch/random123
- Commit: 9545ff6413f258be2f04c1d319d99aaef7521150
- License: BSD-3-Clause (LICENSE)
- Files: include/Random123/philox.h, threefry.h, array.h and features/*.h. Not modified. The generator is header-only; shim.c instantiates `threefry4x64_R(72, ...)`. Every global is renamed `nextssl__threefry4x64_72__*` by build.rs.
