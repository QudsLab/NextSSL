# threshold-generator: upstream

- Upstream: https://github.com/sagemath/sage
- Commit: 6e43b9df94e958975ff6d9286c0cf008123c8cce
- License: GPL-2.0-or-later: no separate license file in the upstream
- Files: `crypto/stream_cipher.py` -> `stream_cipher.py`. Not modified.
- Algorithm: Threshold generator (Bruer 1984) over an odd number of 3 to 9 LFSRs, majority of the outputs. Spec: https://cacr.uwaterloo.ca/hac/about/chap6.pdf
- Byte order: key: per register 16 bytes = connection polynomial (bit j = coefficient of x^j, degree 2 to 63, constant term 1) and state (bit j = j-th output bit, not zero), both big-endian; key stream bits most significant first
