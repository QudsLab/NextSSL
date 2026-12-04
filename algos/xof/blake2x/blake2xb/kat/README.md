# KAT provenance: blake2xb

- Source: testvectors/blake2-kat.h of https://github.com/BLAKE2/BLAKE2 at ed1974ea, arrays `blake2xb_kat` (unkeyed) and `blake2xb_keyed_kat` (key = bytes 00..3f); row n-1 holds the first n bytes of the output of length n. The input is the 256 bytes 00..ff (see ref/genkat-c.c: in[i] = i, key[i] = i).
- Output lengths replayed: 1,16,32,64,65,128,256 (the file has all 1..256).
- Same-source: the file was produced by the reference code in ref/ itself (genkat-c.c), so these are regression vectors, not an independent check. An independent BLAKE2X implementation (e.g. a second language) is still needed.
