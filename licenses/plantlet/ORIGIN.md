# plantlet: upstream

- Upstream: https://github.com/Satyam-Crypto/Restricted_Near-Collision-Attack_on_Plantlet
- Commit: a9b62f94a90b0b1ba5ad025b7bcdd90ed132066d
- License: NOASSERTION: no separate license file in the upstream
- Files: `2_Plantlet_Encryption.sage` -> `2_Plantlet_Encryption.sage`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Plantlet (ToSC 2016/2), 80-bit key, 90-bit IV. Spec: https://doi.org/10.13154/tosc.v2016.i2.52-79
- Byte order: bit strings, first bit = most significant bit
- The IV has 90 bits; this interface takes the first 88 and sets the last two to zero. The paper limits one IV to 2^30 bits. No published vector was found.
