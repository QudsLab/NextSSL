# zmac: upstream

- Upstream: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- Commit: supercop-20261018
- License: GPL-2.0-or-later (LICENSE in this folder)
- Files: `ref/tweakableBC.c` -> `ref/tweakableBC.c`, `ref/tweakableBC.h` -> `ref/tweakableBC.h`. Not modified.
- Algorithm: ZMAC (Iwata, Minematsu, Peyrin, Seurin, CRYPTO 2017) with Deoxys-BC-256, 120-bit tweak. Spec: https://doi.org/10.1007/978-3-319-63697-9_2
- Byte order: tag = the 256-bit output
- The paper leaves the encoding of the domain number open; here it is the first byte of the 128-bit tweak, so a message block has 31 bytes. The paper gives no test vectors.
