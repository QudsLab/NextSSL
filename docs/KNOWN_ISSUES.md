# Known issues

## Fixed after 0.0.2 (in 0.0.3)

Every sanitizer finding listed for 0.0.2 below is fixed. CI run 49026242161 ran the changed algorithms (smoke test and
published vectors) with ASan, UBSan and LeakSanitizer: no finding. CI run 49028805317 repeated it for all 3395: no finding.
Each change is a record in the crate's
`upstream.patches`, with its reason, and is listed in `docs/UPSTREAM_CHANGES.md`. Results are unchanged for valid input.

| Algorithm(s) | Was | Patch |
|---|---|---|
| xxtea | read before the buffer when decrypting | xxtea-decode-first-read |
| phelix | read and write up to 3 bytes past the data; misaligned access | phelix-byte-buffers |
| mercy-6 | pointer before an array; signed shift overflow | mercy-round-loop-bounds, mercy-random-fill-shift |
| py, py6, pypy, tpy, tpy6, tpypy | shift by 32 | py-rotate-by-zero |
| locker-i to ix-r1 | leak on a rejected ciphertext; uninitialised bytes hashed on a failed decoding | locker-free-on-reject, locker-zero-whole-hash |
| hqc1281, hqc1921/1922, hqc2561/2562/2563 (round 1) | leak on a rejected ciphertext | hqc-r1-free-on-reject |
| rlce-kem (all six, round 1) | leak on a rejected ciphertext | rlce-decrypt-free-on-error |
| dags3 | leak on a rejected ciphertext | dags-decapsulation-free-on-reject |
| julius, juliusv1draft | leak on a failed authentication | julius-free-on-reject |
| laemsimon128/192/256v1 | leak on a failed authentication | laem-short-free-on-reject |
| picnic2l1fs, picnic2l3fs, picnic2l5fs | leak on a rejected signature | picnic2-free-on-reject |

`shamir` used the crate `sharks` 0.5.0, whose random coefficients were never 0 (GHSA-jp37-5qhw-mffw): someone who holds one
share less than the threshold could rule out one value per secret byte each time the same secret was split again. It now
uses the maintained fork `blahaj` 0.6.0, and a test checks that every coefficient value occurs. Shares made before still
recombine. A secret that was split many times with 0.0.2 or earlier should be replaced.

## 0.0.2 (owner decision 2026-12-11: release with these listed, fix after)

The ASan/UBSan run of the all-algorithm registry test (`nextssl-registry`, CI run 48613292059, asan 1/3) reported
these sanitizer findings in upstream C/C++ code. Every algorithm crate's own sanitizer test passed (1138 crates);
the findings below show up only when the registry exercises all 3395 algorithms in one binary. Each registry test
part stops at its first finding, so further findings may sit behind these. All affected algorithms are outside the
safe API (root tiers) unless noted.

| Algorithm(s) | Finding | Where |
|---|---|---|
| locker-i/v/vi/vii/ix-r1 | stack-buffer-overflow | NTL `BytesFromGF2X` from `ffi_vec_to_string` (crypto_kem_dec) |
| julius, juliusv1draft | left shift of 202 by 24 not representable in int | `aes.c:556` `SubWord` (julius builds a compat copy that reads the unpatched file) |
| ocb2-aes128 | index 16 out of bounds for `keyblock` | `CryptStateOCB2.cpp:301, 349, 376, 394` |
| simd (SHA-3 r1 SIMD) | left shift of negative value | `simd.c:1006` `compress_small` |
| decim-v1 | heap-buffer-overflow | `ECRYPT_process_bytes` |
| dags3 | memory leak | `decoding_H` |
| (an algorithm using libtommath) | memory leak | `mp_init_size` |

Status: all of them have patches since commit after 936b44e05 (upstream.patches records ffi-vec-to-string-bound,
julius-aes-unsigned-shift, ocb2-evp-final-byte-offset, sph-simd-unsigned-shift, decim-v1-process-bytes-bound,
dags-decoding-free-on-failure, edonk-dec-clear-on-failure; the julius compat file now includes the patched aes.c).
The 0.0.2 release run's ASan report is their first sanitizer check; anything it still reports is listed here.

Second check, CI run 48749647228 (asan 1/3): the earlier findings are gone and the registry test now gets further,
which shows these, all in root-tier upstream code:

| Algorithm(s) | Finding | Where |
|---|---|---|
| locker-i/iv/vi/vii/ix-r1 | memory leak | `crypto_kem_dec` (failure path) |
| julius, juliusv1draft | memory leak | `crypto_aead_decrypt` (failure path) |
| hqc128-1, hqc192-1/2, hqc256-1/2/3 (round-1 HQC) | memory leak | `crypto_kem_dec` / `vector_u32_init` |
| picnic2l1fs | memory leak | `picnic_verify` |
| laemsimon128/192/256v1 | memory leak | `decrypt_short_byte` |
| xxtea | stack-buffer-underflow | `btea` |
| phelix | global/heap-buffer-overflow, misaligned store | `ECRYPT_AE_encrypt/decrypt/authenticate_bytes`, `phelix.c:450` |
| mercy-6 | index -4 out of bounds; left shift of 174 by 24 not representable in int | `fast-mercy.c:167, 296` |
| tpy6 | shift exponent out of range | `tpy6.c:268` |

These are fixed after the 0.0.2 release (upstream.patches records, one per finding).

In a release (publish) run the ASan layer reports findings but does not block the release; on every other run it
still fails the build.
