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

Memcheck follows every value computed from a poisoned byte, so a value that is public but derived from a secret is
reported too. [tools/ct/expected.txt](../tools/ct/expected.txt) lists the operations whose reports were read in a
symbolized build (`NEXTSSL_PRODUCT_STRIP=none`, 2026-12-17) and are of that kind:

| Operation | Where | Why it is not a leak |
|---|---|---|
| ML-DSA sign | libcrux `generate_key_pair` inside sign, `matrix_flat` sampling, the signing loop | the key is expanded from the secret seed on every signature; rho and the matrix A sampled from it are public, and FIPS 204 treats the number of signing rounds as public |
| SLH-DSA sign | `treehashx4`, `fors_sign`, `wots_gen_leafx4` | the tree, leaf and FORS indices come from H_msg(R, ...) and are published in the signature |

ML-KEM decapsulation is clean once only the secret parts of the decapsulation key are poisoned (dk_pke and z; ek and
H(ek) inside it are public). An earlier run poisoned all of it and reported the FIPS 203 key check and the expansion of
A from ek's seed: both public. Every other report is a finding to investigate.

## Status

First CI run 2026-12-17 (run 50028278349): AEAD seal and MAC clean in both products. Since the reviewed run the check
fails the products job on any report outside the accepted list.

Not yet: an expanded ML-DSA key kept in the prepared signer (`signer_new`) would drop the key expansion from every
signature, both its cost and most of these reports.
