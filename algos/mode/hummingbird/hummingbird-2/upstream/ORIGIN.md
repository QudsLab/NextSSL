# hummingbird-2: upstream

- Upstream: https://github.com/bozhu/Hummingbird2-Python
- Commit: 141e3e653153f34d2706b8bd46f316a453f464f7
- License: NOASSERTION: no separate license file in the upstream
- Files: `hb2.py` -> `hb2.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Hummingbird-2 (Engels, Saarinen, Schweitzer, Smith 2011). Spec: https://doi.org/10.1007/978-3-642-25286-0_2
- Byte order: little-endian 16-bit words
- The decryption is the inverse of the encryption of the upstream (which has no decryption). The authenticator of the cipher is not in the upstream and not here.
