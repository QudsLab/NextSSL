# threefry2x64-13: Random123 (verbatim)

- Upstream: https://github.com/DEShawResearch/random123
- Commit: 9545ff6413f258be2f04c1d319d99aaef7521150
- License: BSD-3-Clause (LICENSE)
- Files: include/Random123/philox.h, threefry.h, array.h and features/*.h. Not modified. The generator is header-only; shim.c instantiates `threefry2x64_R(13, ...)`. Every global is renamed `nextssl__threefry2x64_13__*` by build.rs.
- upstream/port/include/: a copy of include/ for wasm32 and Windows ARM64 only (build.rs), with two lines changed: features/gccfeatures.h adds `&& !defined(__wasm__)` and features/msvcfeatures.h adds `&& !defined(_M_ARM64)` to the architecture allow-list that otherwise stops the build. On wasm32 build.rs also defines R123_USE_GNU_UINT128=1 (clang's __int128) so the x86 asm multiply is never chosen; Windows ARM64 uses the portable C multiply. Same algorithm, same KATs.
