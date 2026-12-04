# Known-answer vectors

- source file: `KAT/luov-8-90-351/PQCsignKAT_32.rsp` (sha256 `08747517f4814b488e8ce237ca848c4b22733aef63d32140a9814f20ad340534`)
- package URL: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-1/submissions/KAT_LUOV.zip (zip sha256 `b5a697b05b48397fc94953acb6fae7405d318afe640d4ef8455ad03fb5624ba6`)
- 3 vectors, verbatim hex (lowercased) from the .rsp, verify-only: sm = msg || sig (smlen - mlen = CRYPTO_BYTES = 441). The .rsp's sk is a 32-byte seed; the glue has no seed keygen, so only verify is replayed.
- not replayed at import time (the gate runs once at the end)
