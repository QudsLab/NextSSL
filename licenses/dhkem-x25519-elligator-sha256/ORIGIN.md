# Origin

All files are verbatim.

- `gnunet/crypto_elligator.c`, `gnunet/crypto_hkdf.c`: https://git.gnunet.org/gnunet.git, commit
  8c89d43739dcac566dd7e6875a09132d4d3c0285, src/lib/util/.
- `gnunet/*.inc`: verbatim line ranges of the same commit: `crypto_hpke_common.inc` = src/lib/util/crypto_hpke.c lines
  35-208, `crypto_hpke_elligator.inc` = the same file, lines 317-407, `crypto_ecc_x25519.inc` = src/lib/util/crypto_ecc.c
  lines 806-841.
- `LICENSE`: the repository's COPYING (GNU AGPL v3); the file headers say AGPL-3.0-or-later. The Elligator 2 parts
  derive from CC0 code (https://github.com/Kleshni/Elligator-2).
- `libsodium/`: https://github.com/jedisct1/libsodium, commit 8524e1f3129409416e66cb27c921d44fb70b4c87 (ISC).
- `mini-gmp/`: GNU mini-gmp (LGPL-3.0-or-later OR GPL-2.0-or-later), the copy of algos/sign/hector/hector.

Not upstream code: `compat/` (GNUnet declarations; the GMP `mpn_sec_*` and `mpn_cnd_swap` functions on top of
mini-gmp) and `shim.c`. The mini-gmp arithmetic is variable time, unlike GMP's `mpn_sec_*`: no constant-time claim.
