# cmea: verbatim upstream

- Upstream: https://github.com/Ajaypal91/Cryptoanalysis-of-CMEA-and-RSA
- Commit: 8d9ec16efdd4f4a97320e4955e9fb446694d833f
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `CMEA/CMEA.cpp` -> `CMEA.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: CMEA (TIA TR45.0.A), 24-bit block, 64-bit key. Spec: https://doi.org/10.1007/BFb0052259
- Byte order: the byte arrays are passed to the upstream functions as they are
- The block length is variable in the standard; this is the 3-byte block of the upstream. No published vector was found.
