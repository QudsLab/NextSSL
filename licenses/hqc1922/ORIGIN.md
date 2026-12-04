# ORIGIN: hqc1922

- package: NIST PQC round-1 submission HQC (collection/nist-pqc-r1-hqc)
- source URL: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-1/submissions/HQC.zip
- file: HQC.zip
- sha256: f3c4c4404b2f83a5f1b10a60390dd6803a658d5dea9e23088510735b78ccd079
- subtree: Reference_Implementation/hqc-advanced-III (src/ and lib/rng/rng.c, rng.h); the lib/hash OpenSSL SHA-512 wrapper and the OpenSSL AES call in rng.c are replaced, see compat/ (our glue, not upstream)
- parameter set: hqc-advanced-III; SUPERCOP id hqc1922 (crypto_kem/hqc1922, nistpqc1) has the same pk/sk sizes (5884/5924).
- PQClean files in pqclean/: commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f (aes.c, aes.h, sha2.c, sha2.h, compat.h), byte-identical to the copies used by algos/kem/kyber-r3/kyber512-90s-r3.
- license: NOASSERTION (no license text in the package)
- Why not the SUPERCOP copy: its ref is C++ over NTL and its opt is AVX2-only, and its api.h differs from the NIST KAT in ciphertext size, so the published KAT cannot be replayed on it. The NIST package is portable C and matches KAT_HQC.zip exactly (ct 11752 bytes).
- KAT: KAT_HQC.zip KAT_HQC/Reference_Implementation/PQCkemKAT_5924.rsp
