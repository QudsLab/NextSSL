# Known-answer vectors

- source file: `KAT/luov-80-86-399/PQCsignKAT_32.rsp` (sha256 `4df17cc243139f3da5d18a154e65c846d2bd0162c168d83540bd79cad3cdcc42`)
- package URL: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-1/submissions/KAT_LUOV.zip (zip sha256 `b5a697b05b48397fc94953acb6fae7405d318afe640d4ef8455ad03fb5624ba6`)
- 3 vectors, verbatim hex (lowercased) from the .rsp, verify-only: sm = msg || sig (smlen - mlen = CRYPTO_BYTES = 4850). The .rsp's sk is a 32-byte seed; the glue has no seed keygen, so only verify is replayed.
- not replayed at import time (the gate runs once at the end)
