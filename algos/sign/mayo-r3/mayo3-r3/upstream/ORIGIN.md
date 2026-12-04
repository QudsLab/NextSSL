# ORIGIN: mayo3-r3

- package: MAYO round 3 (PQCMayo/MAYO-C, branch `round3`)
- repository: https://github.com/PQCMayo/MAYO-C
- commit: 805d5705581810f0529f6ae0c398e3d83c3fec29 (2026-08-31, tip of branch round3)
- parameter set: MAYO_3 (src/mayo_3)
- copied verbatim: include/ and src/ (without src/CMakeLists.txt), LICENSE, NOTICE. build.rs defines MAYO_VARIANT=MAYO_3 and MAYO_BUILD_TYPE_REF as upstream's CMake does for the portable C build; src/AVX2 and src/neon are not compiled.
- license: Apache-2.0
