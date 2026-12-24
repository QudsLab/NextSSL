# orthros: upstream

- Upstream: https://github.com/hadipourh/universalattacks
- Commit: 1ca03e3e3c41a5d1863ef32f4279bc2a9319a848
- License: GPL-3.0-or-later (LICENSE in this folder)
- Files: `attack/orthros.c` -> `attack/orthros.c`. Not modified.
- Algorithm: Orthros (Banik et al., ToSC 2021): low-latency 128-bit PRF, 12 rounds. Spec: https://eprint.iacr.org/2021/390
- Byte order: first nibble = high half of the first byte
- The upstream is the code of an integral attack on fewer rounds; the last round is added in the shim from the description in its comment. No published ciphertext was found, so it stays research.
