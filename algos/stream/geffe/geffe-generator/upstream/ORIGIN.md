# geffe-generator: upstream

- Upstream: https://github.com/mikitadaroshkin/geffe-generator
- Commit: 08166652042af33d54d5e17bac1007e081102575
- License: MIT (LICENSE in this folder)
- Files: `GeffeGenerator/GeffeGenerator.java` -> `GeffeGenerator.java`, `GeffeGenerator/LFSR.java` -> `LFSR.java`, `GeffeGenerator/Polynomial.java` -> `Polynomial.java`, `GeffeGenerator/Main.java` -> `Main.java`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Geffe generator (1973), three LFSRs of 30, 31 and 32 bits; the key is the three states. Spec: https://en.wikipedia.org/wiki/Correlation_attack
- Byte order: three big-endian 32-bit states (the top two bits of the first and the top bit of the second are not used); key stream bits most significant first
