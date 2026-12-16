# ORIGIN: bash384

- package: bee2, STB 34.101.77 (bash) hashing, `bashHash` at level 192
- source: https://github.com/agievich/bee2
- commit: 4341f7a5c300f8e6dc292559e671eb899d831433
- license: Apache-2.0 (`LICENSE.txt`, and the `\license` line of every source file)
- copied verbatim: LICENSE.txt, AUTHORS.md, include/bee2/defs.h, include/bee2/core/blob.h, include/bee2/core/err.h, include/bee2/core/mem.h, include/bee2/core/safe.h, include/bee2/core/u16.h, include/bee2/core/u32.h, include/bee2/core/u64.h, include/bee2/core/util.h, include/bee2/core/word.h, include/bee2/crypto/bash.h, src/core/blob.c, src/core/mem.c, src/core/u64.c, src/core/word.c, src/crypto/bash/bash_f.c, src/crypto/bash/bash_f32.c, src/crypto/bash/bash_f64.c, src/crypto/bash/bash_hash.c
- why this source: the earlier SUPERCOP copy of bee2 (supercop-20261018 crypto_hash/bash384) carried the old
  GPL-3.0 notice; bee2 itself is Apache-2.0 today, and its own build defines the byte order (defs.h).
