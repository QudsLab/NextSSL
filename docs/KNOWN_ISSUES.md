# Known issues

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

In a release (publish) run the ASan layer reports findings but does not block the release; on every other run it
still fails the build.
