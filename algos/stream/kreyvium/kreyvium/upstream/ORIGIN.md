# kreyvium: upstream

- Upstream: https://github.com/isec-tugraz/hybrid-HE-framework
- Commit: dafd7e73f6b874a2ece5a4a308ce6f863aa33d1b
- License: MIT (LICENSE in this folder)
- Files: `ciphers/kreyvium/plain/kreyvium_plain.cpp` -> `kreyvium_plain.cpp`, `ciphers/kreyvium/plain/kreyvium_plain.h` -> `kreyvium_plain.h`, `ciphers/kreyvium/plain/testvectors.h` -> `testvectors.h`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Kreyvium (FSE 2016), 128-bit key, 128-bit IV. Spec: https://eprint.iacr.org/2015/113
- Byte order: first bit = most significant bit
