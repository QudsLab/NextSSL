# include/ - NextSSL compat headers (NOT upstream code)

These headers replace OpenSSL's Perl-generated public headers (`*.h.in`) for the minimal build. They declare only what
consumers (NIST / SUPERCOP / CAESAR reference code) use, and every function is routed to a verbatim file in
`../upstream/` or to a small glue file in `../glue/`. Verbatim public headers (aes.h, sha.h, md5.h, des.h, mdc2.h,
hmac.h, modes.h, e_os2.h, macros.h, opensslconf.h, byteorder.h) are added next to these by `build.rs` into one
`openssl/` directory (exported as `DEP_NEXTSSL_OSSL_MIN_INCLUDE`).

Covered: AES block (+ECB/CBC/CFB128/OFB128 raw API), AES-ECB/CBC/CTR/GCM through EVP, MD5, SHA-1, SHA-224/256/384/512,
SHA3-224..512, SHAKE128/256 (FinalXOF + Squeeze), HMAC() / HMAC_CTX (new API), DES core + DES_ecb3/cbc, MDC-2,
RAND_bytes via the caller's entropy callback, OPENSSL_cleanse, CRYPTO_memcmp, FIPS_mode*, ERR_* no-ops.

NOT covered (compile error or explicit failure, never silent): BN_*/RSA_*/EC_*/DH_*/DSA_*, EVP_PKEY*, providers and
OSSL_PARAM, BIO, ASN1/X509/PEM, engines, any cipher/digest not listed above, pre-1.1 stack contexts
(EVP_CIPHER_CTX_init, EVP_MD_CTX_init, HMAC_CTX_init), the OpenSSL error queue (ERR_get_error is always 0).
