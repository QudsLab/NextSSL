# lizard: upstream

- Upstream: https://github.com/KozlovIvan/LizardC
- Commit: fd03a91f8e117a54dd74871907faf3e6de5cccaa
- License: NOASSERTION: no separate license file in the upstream
- Files: `main.c` -> `main.c`, `lizard.h` -> `lizard.h`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Lizard (ToSC 2017/1), 120-bit key, 64-bit IV. Spec: https://doi.org/10.13154/tosc.v2017.i1.45-79
- Byte order: bit strings, first bit = most significant bit of the first byte
- The upstream keeps every past state in global arrays and stops after 128 bits; the port keeps the current state only. The paper limits one IV to 2^18 bits.
