# pomaranch-v3: upstream

- Upstream: https://www.ecrypt.eu.org/stream/p3ciphers/pomaranch/pomaranch_p3source.zip
- Sha256: 2cf269797a03e8f84d5dd4fef23b5613f9f86e106fd664f73e557d53566931a8
- License: NOASSERTION: no separate license file in the upstream
- Files: `Implem_v3.cpp` -> `Implem_v3.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Pomaranch version 3 (eSTREAM phase 3), 128-bit key, 160-bit IV. Spec: https://www.ecrypt.eu.org/stream/pomaranchp3.html
- Byte order: key: eight big-endian 16-bit words; IV and key stream: first bit = most significant bit
- The upstream IV has 162 bits; this interface takes the first 160 and sets the last two to zero, as in the test vectors.
