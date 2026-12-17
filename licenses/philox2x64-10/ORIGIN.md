# philox2x64-10: Random123 (verbatim)

- Upstream: https://github.com/DEShawResearch/random123
- Commit: 9545ff6413f258be2f04c1d319d99aaef7521150
- License: BSD-3-Clause (LICENSE)
- Files: include/Random123/philox.h, threefry.h, array.h and features/*.h. Not modified. The generator is header-only; shim.c instantiates `philox2x64_R(10, ...)`. Every global is renamed `nextssl__philox2x64_10__*` by build.rs.
