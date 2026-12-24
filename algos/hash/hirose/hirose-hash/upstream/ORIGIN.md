# hirose-hash: upstream

- Upstream: https://github.com/germancq/hirose_present_hash_function
- Commit: 7d776f319789743d65914b65b07468841ce7d21f
- License: GPL-3.0 (LICENSE in this folder)
- Files: `python/hirose_present.py` -> `hirose_present.py`, `python/present.py` -> `present.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Hirose double-block-length hash over PRESENT-80. Spec: Hirose: Some plausible constructions of double-block-length hash functions, FSE 2006
- Byte order: message = 16-bit words, little-endian, first word first (the least significant word of the Python integer); digest = hl || hr, big-endian; no padding, the length must be even
