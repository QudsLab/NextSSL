# Constant-time checks

CommonSSL and TinySSL are checked for secret-dependent branches and memory accesses by the method of ctgrind and
TIMECOP: the secret inputs are marked undefined for Valgrind's memcheck, which then reports every branch and every
memory index that depends on them. The harness is [tools/ct/ct_check.c](../tools/ct/ct_check.c); it calls the shipped
library through its C ABI, so it checks the code users run (release build, product profile).

| Operation | Secret | Algorithms |
|---|---|---|
| AEAD seal | key | aes-256-gcm, chacha20-poly1305, xchacha20-poly1305, aes-256-gcm-siv, aegis256, xaes-256-gcm |
| MAC tag | key | hmac-sha512, kmac256 (CommonSSL also hmac-sha3-512) |
| KEM decapsulation | private key | ml-kem-1024 (CommonSSL also ml-kem-768) |
| Signing | private key | ml-dsa-87, slh-dsa-shake-256f (CommonSSL also ml-dsa-65) |

Run: `bash tools/ct/run.sh` after `python tools/product_build.py tinyssl` and `commonssl` on Linux x86_64 with Valgrind
installed. CI runs it in the products job (Linux x64) and keeps the logs as the `ct-<platform>` artifact.

## What it does not cover

- AEAD open and MAC verify: whether a tag is accepted depends on the key by definition, and memcheck cannot tell a
  declassified accept/reject from a leak.
- Timing differences that do not come from branches or memory indices (variable-time CPU instructions such as
  division on some processors). This needs statistical tests (dudect), which are not run yet.
- Platforms other than Linux x86_64, and the NextSSL archive's other algorithms.

## Accepted findings

[tools/ct/expected.txt](../tools/ct/expected.txt) lists the operations whose reports are understood: ML-DSA's
rejection sampling, whose round count FIPS 204 treats as public. Every other report is a finding to investigate.

## Status

The check is report-only (the CI step may fail without failing the job) until its first results have been reviewed.
