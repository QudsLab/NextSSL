# threefry2x64-32: Random123 (verbatim)

- Upstream: https://github.com/DEShawResearch/random123
- Commit: 9545ff6413f258be2f04c1d319d99aaef7521150
- License: BSD-3-Clause (LICENSE)
- Files: include/Random123/philox.h, threefry.h, array.h and features/*.h. Not modified. The generator is header-only; shim.c instantiates `threefry2x64_R(32, ...)`. Every global is renamed `nextssl__threefry2x64_32__*` by build.rs.
