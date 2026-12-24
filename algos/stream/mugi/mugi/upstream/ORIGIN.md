# mugi: upstream

- Upstream: https://github.com/Wh1terat/pymugi
- Commit: f28ee50dab0dbdb68d458a50856e1e5ebfeef5e8
- License: GPL-3.0-only (LICENSE in this folder)
- Files: `pymugi/mugi.py` -> `mugi.py`, `tests/test_example_vectors.py` -> `test_example_vectors.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: MUGI (Hitachi, FSE 2002; ISO/IEC 18033-4), 128-bit key, 128-bit IV. Spec: https://www.hitachi.com/rd/yrl/crypto/mugi/
- Byte order: the byte arrays are passed to the upstream functions as they are
