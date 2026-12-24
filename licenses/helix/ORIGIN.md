# helix: upstream

- Upstream: https://sourceforge.net/projects/xhelix/
- Commit: 
- License: LGPL-2.1-or-later (LICENSE in this folder)
- Files: `helixmodule.c` -> `helixmodule.c`, `helix_test.py` -> `helix_test.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Helix (Ferguson et al., FSE 2003): stream cipher with authentication. Spec: https://doi.org/10.1007/978-3-540-39887-5_24
- Byte order: the byte arrays are passed to the upstream functions as they are
