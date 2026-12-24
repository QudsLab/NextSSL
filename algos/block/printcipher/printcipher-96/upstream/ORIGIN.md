# printcipher-96: verbatim upstream

- Upstream: https://github.com/bozhu/PRINTcipher-Python
- Commit: a9a8985be841da427eca8ad2e061473c52324569
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `printcipher.py` -> `printcipher.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: PRINTcipher-96 (CHES 2010), 96-bit block, 160-bit key, 96 rounds. Spec: https://doi.org/10.1007/978-3-642-15031-9_2
- Byte order: big-endian numbers; key = round key || permutation key
