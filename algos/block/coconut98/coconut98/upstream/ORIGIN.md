# coconut98: verbatim upstream

- Upstream: https://gist.github.com/gquere/930d2f15b9a1efab0ac5a06744df5e41
- Sha256: 5e10500211ba608878e213dbc732ff30244efb52ba7a6d07113c3392e2b6b9df
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `coconut98.py` -> `coconut98.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: COCONUT98 (STACS 1998), 64-bit block, 256-bit key. Spec: https://doi.org/10.1007/BFb0028566
- Byte order: big-endian numbers
- K7 || K8 = 0 has no inverse in the decorrelation module: such a key cannot decrypt (as in the paper, the key must have K7K8 != 0).
