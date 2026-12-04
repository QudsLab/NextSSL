# Known-answer vectors

- source file: `KAT/luov-48-49-242/PQCsignKAT_32.rsp` (sha256 `0bce255fdeca238333ff668124853db115fe7f2a3b645a4c5b464eaddd81982e`)
- package URL: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-1/submissions/KAT_LUOV.zip (zip sha256 `b5a697b05b48397fc94953acb6fae7405d318afe640d4ef8455ad03fb5624ba6`)
- 3 vectors, verbatim hex (lowercased) from the .rsp, verify-only: sm = msg || sig (smlen - mlen = CRYPTO_BYTES = 1746). The .rsp's sk is a 32-byte seed; the glue has no seed keygen, so only verify is replayed.
- not replayed at import time (the gate runs once at the end)
