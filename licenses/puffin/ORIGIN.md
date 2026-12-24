# puffin: verbatim upstream

- Upstream: https://github.com/psve/cryptagraph
- Commit: 87fd6ef887e0666f10992729e568d81b00ac7249
- License: GPL-3.0-only: no license text in the upstream; recorded, not granted
- Files: `puffin.rs` -> `puffin.rs`, `data/puffin.perm` -> `data/puffin.perm`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: PUFFIN (Cheng, Heys, Wang 2008), 64-bit block, 128-bit key. Spec: https://doi.org/10.1109/DSD.2008.34
- Byte order: big-endian 64-bit block, key bytes 0-7 are k0
- The upstream inverts key bits in every round, because its condition "r != 2 || r != 5 || r != 6 || r != 8" is always true; the paper leaves some rounds out. This port keeps the behaviour of the upstream. No published vector was found, so it stays a candidate.
