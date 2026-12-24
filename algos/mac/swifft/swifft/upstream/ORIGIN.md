# swifft: upstream

- Upstream: https://github.com/micciancio/SWIFFT
- Commit: f9b3e55e0bb32eb556f97afa18890a9811d04635
- License: GPL-2.0-or-later (LICENSE in this folder)
- Files: `swifft.c` -> `swifft.c`, `swifft.h` -> `swifft.h`, `setup.c` -> `setup.c`. Modified (portability only): `setup.c`: `void setupKey(HashKey key) { // Reduce key mod P and initialize keysum ` -> `/* NextSSL patch: the key is changed in place; the original passes HashKey by value and its result is lost. */ void setupKey_p(HashKey *kp) { // Reduce key mod P and initialize keysum `, `key.keyval[i][j/W][j%W] = center(key.keyval[i][j/W][j%W]);       sum += key.keyval[i][j/W][j%W];` -> `kp->keyval[i][j/W][j%W] = center(kp->keyval[i][j/W][j%W]);       sum += kp->keyval[i][j/W][j%W];`, `key.keysum[j/W][j%W]` -> `kp->keysum[j/W][j%W]`; `swifft.h`: `void setupKey(HashKey key);` -> `void setupKey_p(HashKey *kp);`.
- Algorithm: SWIFFT compression function (Lyubashevsky, Micciancio, Peikert, Rosen, FSE 2008), n = 64, m = 16, p = 257, keyed. Spec: https://eprint.iacr.org/2008/ (FSE 2008, LNCS 5086); https://github.com/micciancio/SWIFFT
- Byte order: the byte arrays are passed to the upstream functions as they are
