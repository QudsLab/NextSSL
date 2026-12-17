# KAT provenance: aich

- `kat.json`: 8 short messages from `aich_tests` in librhash/test_lib.c (digests in base32/hex there, stored here as hex).
- `rhash-long.json`: 4 long messages (1,000,000 x 'a' and, for ED2K/AICH, 9728000-byte chunk-boundary messages of zero bytes) from test_lib.c; cases the upstream disables with `#if 0` are left out.
- Same package as the code. Upstream: https://github.com/rhash/RHash@3f34a07e513b6ef252210bcd5b8b2d0b1221cdcb.
