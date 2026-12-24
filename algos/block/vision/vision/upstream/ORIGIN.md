# vision: verbatim upstream

- Upstream: https://github.com/KULeuven-COSIC/Marvellous
- Commit: b265d9a98d85c4f856a0ba2590045ac03dc241c2
- License: MIT (LICENSE in this folder)
- Files: `instance_generator.sage` -> `instance_generator.sage`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Vision (Aly, Ashur, Ben-Sasson, Dhooghe, Szepieniec 2019) over GF(2^128), m = 4: 512-bit block and key, 10 double rounds. Spec: https://eprint.iacr.org/2019/426
- Byte order: each state element is 16 little-endian bytes, bit i = coefficient of x^i
