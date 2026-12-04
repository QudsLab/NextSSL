# ORIGIN: fslwe69

- url = https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz, sha256 = 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- files byte-identical: ref/api.h, ref/aux.cpp, ref/aux.h, ref/fs_lwe_sign.cpp, ref/fs_lwe_sign.h, ref/sizes.h

Files `ref/aux.h` and `ref/aux.cpp` are stored as `ref/fslwe_aux.h` and `ref/fslwe_aux.cpp` (`aux` is a reserved device name on Windows, git there cannot store it). Contents unchanged; the three `#include "aux.h"` lines are redirected through upstream.patches.
