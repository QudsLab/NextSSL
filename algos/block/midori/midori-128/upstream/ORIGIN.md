# midori-128: verbatim upstream

- Upstream: https://github.com/Crypto-TII/claasp
- Commit: f2239d639ae5c4a013947ce9121c6f4464584758
- License: GPL-3.0-or-later (LICENSE in this folder)
- Files: `claasp/ciphers/block_ciphers/midori_block_cipher.py` -> `midori_block_cipher.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Midori128 (ASIACRYPT 2015), 128-bit block, 128-bit key, 20 rounds. Spec: https://eprint.iacr.org/2015/1142
- Byte order: the byte arrays are passed to the upstream functions as they are
