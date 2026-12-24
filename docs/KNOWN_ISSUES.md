# Known issues

## Found after 0.0.3 (fixed on main, in the next release)

SUPERCOP's own test (`try.c`, run through the C ABI by `tools/supercop_try.py`) and the published test vectors that a test now
replays found these. Each is fixed in the crate's wiring or build. The C code is the upstream's, unchanged.

- **qameleon128128128tcgpv1, qameleon12812864gpv1:** decryption takes the message length from the last 8 bytes of the
  ciphertext and writes that many bytes before it checks the tag. A forged ciphertext made it read past a 16-byte stack buffer
  and write past the output (AddressSanitizer). The glue now rejects a ciphertext whose length does not match that field,
  before any C code runs.
- **rlce-kem-128a/128b/192a/192b/256a/256b-r1:** the GF(2^m) tables are built lazily, by key generation and encryption only.
  Decapsulating in a process that had not run either read a NULL table and crashed (the published KAT did so in CI). Two
  threads making their first call at once could race on the tables. The glue now builds them once, before any C call.
- **kyber512/768/1024-90s-r2:** the build lacked the upstream Makefile's `-DKYBER_90S`, so these were plain Kyber (SHAKE)
  under the 90s name. They now build as the Makefile does, and the NIST round-2 KAT vectors decapsulate.
- **usaber-90s-r3:** the variant's `SABER_params.h` ships with Saber90s commented out, so the crate was plain uSaber. Saber90s
  is set now. No published vectors exist for this variant.
- **bash256, bash384, bash512:** the SUPERCOP copy of bee2's code has no `defs.h`, so `OCTET_ORDER == BIG_ENDIAN` read
  `0 == 0`, and every word was byte-swapped on little-endian machines. The output did not match STB 34.101.77. The build now
  sets the byte order, and the standard's Appendix A.3 vectors pass.
- **pi16cipher096v2 … pi64cipher256v2 (6):** the wired SUPERCOP `ref` code returns an 8192-byte tag and fails SUPERCOP's
  own test. They now use SUPERCOP's `ref3`, which reproduces the published checksum.
- **beamsplitter, bebb4185:** the hash depends on GCC's strict-aliasing optimisation (the code writes through `uint32_t*`
  and reads through `uint64_t*`). These are built with `-fno-strict-aliasing` now, which gives SUPERCOP's published checksum.
- **snow-2-0:** only a 16-byte key was accepted. SUPERCOP's snow-2-0 uses 32 bytes, and the upstream allows both, so the
  glue now accepts both.

- **hqc-128/192/256-r3, hqc-128/192/256-v5 (Windows only):** `parameters.h` builds a mask with `1UL << (n % 64)`.
  `unsigned long` is 32 bits on Windows, and for HQC-256 the shift is 37, so the Windows library did not decapsulate the
  NIST KAT (Linux and macOS were right). A patch in `upstream.patches` makes it `1ULL`. hqc-rmrs already had the same patch.
- **ecdh-sect163k1 … ecdh-sect571r1 (10):** not a bug, a note: Crypto++'s `ECDH<EC2N>` multiplies by the cofactor
  (SP 800-56A "ECC CDH"), so plain-ECDH vectors (Wycheproof) do not apply. The NIST CAVP ECC CDH vectors do, and pass.

Open:
- **RUSTSEC-2026-0620** (`curve25519-dalek` before 5.1.0, wrong scalar multiplication in the AVX-512 backend): no fixed 4.x
  release exists. Still on 4.1.3 through their upstreams: `bulletproofs-range`, `frost-ed25519-sha512`,
  `frost-ristretto255-sha512`, `spake2-ed25519`, `vrf-schnorrkel-sr25519`, `oprf-*` (4), `opaque-*` (4).
- **RUSTSEC-2026-0387** (`crypto-bigint` before 0.7.6, secret-dependent timing): 0.5.5 comes in through `elliptic-curve` 0.13.
  Affected: `oprf-*` (4), `opaque-*` (4), `frost-p256-sha256`, `frost-secp256k1-sha256`, `frost-secp256k1-tr`,
  `bulletproofs-plusplus`, `thr-cggmp21`.
  None of these ids is in the safe API, CommonSSL or TinySSL.
- **GCKSign in 0.0.3 and earlier** (`gcksign-ii`, `gcksign-iii`, `gcksign-v`, research, root API only): any key accepts a
  crafted signature of the *empty* message, because the upstream reports success when it rejects. Fixed for 0.0.4.
- **Short signatures in 0.0.3 and earlier** (research and broken signature ids and one candidate, whose upstream does not check the
  length, for example `gemss*`, `sqisign-lvl*`, `mirith-*`, `wave*`): a shortened signature makes `verify` read past its
  buffer. No forgery was found this way. Fixed for 0.0.4: each id demands the length its format needs.
- **All-zero KEM secret in 0.0.3 and earlier** (research and broken KEM ids, root API only): the adapter ignored the failure code of
  the upstream, so a rejected ciphertext gave an all-zero shared secret as if it were valid. An attacker who sends a bad
  ciphertext then knows the secret. Fixed for 0.0.4: `decaps` returns an error. Affected ids in 0.0.3 (53):
  `bigquake1`, `bigquake3`, `bike1-l1-r2`, `bike2-l1-r2`, `bike3-l1-r2`, `dags3`, `hqc-128-r3`, `hqc-192-r3`, `hqc-256-r3`, `hqc-rmrs-128`, `hqc-rmrs-192`, `hqc-rmrs-256`, `lepton`, `lima-encapcca`, `lima-encapcpa`, `lima2p1024cca`, `lima2p2048cca`, `limasp1018cca`, `limasp1306cca`, `limasp1822cca`, `limasp2062cca`, `locker-i-r1`, `locker-ii-r1`, `locker-iii-r1`, `locker-iv-r1`, `locker-ix-r1`, `locker-v-r1`, `locker-vi-r1`, `locker-vii-r1`, `locker-viii-r1`, `lotus128`, `lotus192`, `lotus256`, `ntru-plus`, `ntruhrss701-r1`, `ntrukem443`, `ntrulpr4591761`, `ntruplus1152`, `ntruplus576`, `ntruplus768`, `ntruplus864`, `r-emblem1056`, `r-emblem928`, `rollo-ii-128`, `rollo-ii-192`, `rollo-ii-256`, `rqc-128`, `rqc-128-r2-2019`, `rqc-192`, `rqc-192-r2-2019`, `rqc-256`, `rqc-256-r2-2019`, `sntrup4591761`.
- **`ntrukem443` and `ntrukem743` in 0.0.3 and earlier** (root API only): the upstream picks its parameter set by the first byte of the
  key or ciphertext without checking it, so a crafted ciphertext could crash the process; and a rejected ciphertext printed values
  derived from the secret to stderr. Fixed for 0.0.4: the byte is checked first, and nothing is printed.
- **LIMA in 0.0.3 and earlier** (`lima-encapcca`, `lima-encapcpa`, `lima2p*`, `limasp*`, research, root API only): the upstream takes the
  parameter set and an element count from the ciphertext without a bound, so a crafted ciphertext writes past an array in `decaps`.
  Do not decapsulate untrusted LIMA ciphertexts with 0.0.3. Fixed for 0.0.4: any other header is an error before the C code runs.
- **mirith-\*:** the upstream rejects every signature of the empty message, also a valid one.
- **wasm32 has no unwinding:** `zk-winterfell`, `fhe-bfv`, `fhe-bgv` and `fhe-ckks` stop the module on some corrupt inputs there;
  other targets return an error.
- **enchilada256v1:** SUPERCOP's checksum comes from the reference code as it is, which reads past its AES context (two
  NextSSL patches in `upstream.patches` fix that). So the published checksum cannot be reproduced by a memory-safe build.
- **md6d512:** SUPERCOP's only implementation does not reproduce SUPERCOP's own published checksum either.
- **giophantus-iec*-pke-r1:** the upstream prints debug text to stdout during decryption.

## Fixed after 0.0.2 (in 0.0.3)

Every sanitizer finding listed for 0.0.2 below is fixed. CI run 49028805317 ran the library's test with ASan, UBSan and LeakSanitizer:
no finding. That run leaves out the algorithms whose single check takes many minutes, so those were checked separately before this
release. That found memory errors in 18 of them (three families), fixed here as well: verifying a damaged signature, or a correct
signature with another message, could read or write outside a buffer. Each change is a record in the crate's `upstream.patches`, with
its reason, and is listed in `docs/UPSTREAM_CHANGES.md`. Results are unchanged for valid input.

Not checked with the sanitizers, because one run takes hours there: most XMSS, XMSS-MT, LMS and HSS sets with trees of height 15 and
more. They use the same code as the smaller sets, which are checked. The 20 sets that are marked "pending" in the algorithm lists were
not run at all.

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
| preon128a to preon256c (all nine) | the verifier trusted lengths inside the signature: read past the proof, possible crash; leaks | preon-verify-1 to -19, preon-sign-free-transcript |
| less-1b/1i/1s/3b/3s/5b/5s-r1 | the verifier trusted column numbers in the signature: write past an array | less-verify-1 to -5 |
| enhanced-pqsigrm-pqsigrm612-kpqc | read past a buffer in key generation; message length in the signature not checked; leaks; misaligned access | pqsigrm612-memory-1 to -9 |
| enhanced-pqsigrm-pqsigrm613 | one byte written past a buffer when signing; message length in the signature not checked; leaks; misaligned access | pqsigrm613-memory-1 to -8 |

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
